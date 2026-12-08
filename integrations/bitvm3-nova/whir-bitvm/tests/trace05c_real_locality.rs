//! TRACE-05C real locality profile. The V2 executor remains the reference.
//! This is an optimistic hash-cost model for prescribed straight-line macros,
//! not a fused transition verifier, gate measurement, or security qualification.
use std::{collections::BTreeMap, fs, path::PathBuf, time::Instant};

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spartan_whir::{PoseidonProof, QuinticExtension as EF};
use whir_bitvm::{
    spark_program_v2::{
        SHZ_K1_PROFILE_ID_V2, SHZ_K1_RELATION_ID_V2, compile_spark_verifier_program_v2,
    },
    trace_vm::{
        CompactSparkVkJson, ProofTapeTree, decode_bincode_public_inputs_u32,
        frame_poseidon_spark_proof,
    },
    trace_vm_v2::{
        AuthenticatedMemoryV2, CapturePolicyV2, InstructionV2, VmHeaderV2, VmRegsV2,
        CODE_DEPTH_V2, MEM_DEPTH_V2, MEM_SLOTS_V2, PROOF_TAPE_DEPTH_V2,
        MTV2_ASSERT_U_EQ_MEM, MTV2_BRANCH, MTV2_HALT, MTV2_MEM_LOAD, MTV2_MEM_STORE,
        MTV2_PROOF_READ_AT, MTV2_PROOF_READ_WORD,
        execute_program_v2_with_observer, instruction_op_signature_v2,
    },
};

const WIDTHS: [usize; 7] = [2, 4, 8, 16, 32, 64, 128];
const PINNED_VK: &str = "2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271";
const PINNED_PROGRAM: &str = "f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6";
const PINNED_CODE: &str = "2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d";
// TRACE04B G5 measured per-kind generic circuit counts. Reweight using actual runs.
const NONFREE: [u64; 6] = [1582469, 3153191, 1467800, 1229907, 2212211, 3244810];
const MEM_KIND: u8 = 5;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Plan {
    start: u32,
    len: usize,
}

fn eligible(pc: usize, inst: &InstructionV2) -> bool {
    inst.kind == MEM_KIND && inst.sub_op < MTV2_BRANCH && inst.sub_op != MTV2_HALT
        && inst.next_pc as usize == pc + 1
}

/// Canonical conservative static partition. No dynamic branch or terminal inside a
/// group; every nonfallthrough edge/branch target is an independently pinned boundary.
/// Unsupported kinds remain singleton V2 steps. Static ROM, not proof or witness,
/// selects the partition. No claim that an actual macro circuit implements it yet.
fn static_plan(code: &[InstructionV2], width: usize) -> Vec<Plan> {
    static_plan_arm(code,width,false)
}

/// Arm B permits one authenticated branch as the last microstep only.
/// Target marking is identical to the conservative arm; every non-final
/// microstep must still fall through, so entry into an interior PC is invalid.
fn static_plan_arm(code: &[InstructionV2], width: usize, terminal_branch: bool) -> Vec<Plan> {
    assert!(width > 0 && width <= 128);
    let n = code.len();
    let mut target = vec![false; n];
    if n > 0 {
        target[0] = true;
    }
    for (pc, inst) in code.iter().enumerate() {
        let next = inst.next_pc as usize;
        if next < n && next != pc + 1 {
            target[next] = true;
        }
        if inst.kind == MEM_KIND && inst.sub_op == MTV2_BRANCH {
            let branch = inst.branch_pc as usize;
            if branch < n {
                target[branch] = true;
            }
        }
    }
    let mut plan = vec![Plan { start: 0, len: 0 }; n];
    let mut pc = 0;
    while pc < n {
        let mut len = 1;
        if eligible(pc, &code[pc]) {
            while len < width && pc + len < n && !target[pc + len]
                && eligible(pc + len, &code[pc + len])
            {
                len += 1;
            }
            if terminal_branch && len < width && pc + len < n && !target[pc + len]
                && code[pc + len].kind == MEM_KIND && code[pc + len].sub_op == MTV2_BRANCH
            {
                len += 1;
            }
        }
        plan[pc..pc+len].fill(Plan { start: pc as u32, len });
        pc += len;
    }
    plan
}

#[derive(Clone, Copy, Debug)]
struct Touch {
    addr: u32,
    old: [u32; 8],
    new: Option<[u32; 8]>,
}

#[derive(Default)]
struct Access {
    ram: [Option<Touch>; 2],
    tape: Option<u32>,
}

fn indexed_addr(inst: &InstructionV2, regs: &VmRegsV2) -> Result<u64, String> {
    if inst.flags & !1 != 0 || ((inst.flags & 1) == 0 && inst.aux != 0)
        || ((inst.flags & 1) != 0 && inst.aux & !7 != 0) {
        return Err("noncanonical indexed address in observed trace".into());
    }
    Ok(u64::from(inst.imm0) + if inst.flags & 1 != 0 {
        u64::from(regs.r[(inst.aux & 7) as usize])
    } else { 0 })
}

fn ram_touch(mem: &AuthenticatedMemoryV2, addr: u64, new: Option<[u32;8]>)
    -> Result<Touch, String> {
    if addr >= MEM_SLOTS_V2 as u64 {
        return Err(format!("observer RAM address out of range: {addr}"));
    }
    Ok(Touch { addr: addr as u32, old: mem.read(addr as usize), new })
}

/// Independent observation of the actual authenticated data accesses from the
/// pre-state. For the real accepted fixture, an invalid address is a hard error.
/// The V2 executor separately verifies every local witness.
fn accesses(inst: &InstructionV2, hdr: &VmHeaderV2, regs: &VmRegsV2,
    mem: &AuthenticatedMemoryV2) -> Result<Access, String> {
    let mut a = Access::default();
    match inst.kind {
        1 => {
            a.ram[0] = Some(ram_touch(mem, u64::from(inst.imm0), None)?);
            if inst.aux > 8 {
                a.ram[1] = Some(ram_touch(mem, u64::from(inst.imm1), None)?);
            }
        }
        4 => {
            let addr = if inst.flags & 1 != 0 {
                regs.r[(inst.aux & 7) as usize]
            } else { inst.imm0 };
            a.ram[0] = Some(ram_touch(mem, u64::from(addr), None)?);
        }
        MEM_KIND => match inst.sub_op {
            MTV2_MEM_LOAD | MTV2_MEM_STORE | MTV2_ASSERT_U_EQ_MEM => {
                let addr = indexed_addr(inst, regs)?;
                let new = if inst.sub_op == MTV2_MEM_STORE { Some(regs.u) } else { None };
                a.ram[0] = Some(ram_touch(mem, addr, new)?);
            }
            MTV2_PROOF_READ_WORD | MTV2_PROOF_READ_AT => {
                let addr = if inst.sub_op == MTV2_PROOF_READ_WORD {
                    u64::from(hdr.proof_cursor)
                } else { indexed_addr(inst, regs)? };
                if addr >= u64::from(hdr.proof_len) {
                    return Err("observer proof address out of range on accepted fixture".into());
                }
                a.tape = Some((addr >> 3) as u32);
            }
            _ => {}
        },
        _ => {}
    }
    Ok(a)
}

// A leaf input is <=55 bytes for all three domains, an internal input is 65.
// Count SHA-256 compression blocks, not Boolean gates or wall-clock speedup.
fn individual(depth: usize) -> u64 { 1 + 2 * depth as u64 }

/// Distinct internal ancestors of sorted, deduplicated leaf indices.
fn parents(depth: usize, sorted: &[u32]) -> u64 {
    if sorted.is_empty() { return 0; }
    if sorted.len() == 1 { return depth as u64; }
    (1..=depth).map(|shift| {
        let mut count = 1u64;
        let mut last = sorted[0] >> shift;
        for &a in &sorted[1..] {
            let x = a >> shift;
            if x != last { count += 1; last = x; }
        }
        count
    }).sum()
}

fn range_parents(depth: usize, start: u32, len: usize) -> u64 {
    let end = start + len as u32 - 1;
    (1..=depth).map(|shift| u64::from((end >> shift) - (start >> shift) + 1)).sum()
}

fn union_cost(depth: usize, sorted: &[u32]) -> (u64, u64) {
    if sorted.is_empty() { return (0, 0); }
    let p = parents(depth, sorted);
    let leaves = sorted.len() as u64;
    // In a binary union tree with p internal nodes, there are p+1 leaves,
    // some opened by the witness and the remainder canonical frontier siblings.
    (leaves + 2*p, p+1-leaves)
}

#[derive(Clone, Copy, Default, Serialize, Debug, PartialEq, Eq)]
struct Cost {
    code: u64,
    ram: u64,
    tape: u64,
}

impl Cost {
    fn total(&self) -> u64 { self.code + self.ram + self.tape }
    fn add(&mut self, other: Self) {
        self.code += other.code;
        self.ram += other.ram;
        self.tape += other.tape;
    }
}

#[derive(Default)]
struct Group {
    start: u32,
    expected: usize,
    pos: usize,
    ram_accesses: u64,
    writes: u64,
    tape_reads: u64,
    ram: Vec<RamEntry>,
    addrs: Vec<u32>,
    dirty: Vec<u32>,
    tape: Vec<u32>,
}

struct RamEntry {
    addr: u32,
    before: [u32;8],
    current: [u32;8],
}

#[derive(Default, Serialize)]
struct Metrics {
    width: usize,
    static_groups: usize,
    dynamic_leaves: u64,
    microsteps: u64,
    multi_microsteps: u64,
    length_histogram: BTreeMap<usize,u64>,
    ram_accesses: u64,
    ram_writes: u64,
    tape_reads: u64,
    ram_group_unique: u64,
    ram_group_dirty: u64,
    tape_group_unique: u64,
    ram_group_frontier_nodes: u64,
    tape_group_frontier_nodes: u64,
    code_group_frontier_nodes: u64,
    baseline_blocks: Cost,
    candidate_blocks: Cost,
    max_candidate_blocks_per_leaf: u64,
    max_ram_touched_per_leaf: usize,
    max_tape_chunks_per_leaf: usize,
}

struct Profile {
    plan: Vec<Plan>,
    group: Group,
    metrics: Metrics,
}

impl Profile {
    fn new(code: &[InstructionV2], width: usize, terminal_branch: bool) -> Self {
        let plan = if terminal_branch { static_plan_arm(code,width,true) } else { static_plan(code,width) };
        let static_groups = plan.iter().enumerate().filter(|(i,p)| *i == p.start as usize).count();
        Self { plan, group: Group::default(),
            metrics: Metrics { width, static_groups, ..Metrics::default() } }
    }

    fn step(&mut self, hdr: &VmHeaderV2, a: &Access) -> Result<(),String> {
        let p = *self.plan.get(hdr.pc as usize).ok_or("observer PC out of range")?;
        let g = &mut self.group;
        let m = &mut self.metrics;
        if u64::from(hdr.step_index) != m.microsteps {
            return Err("observer skipped/duplicated microstep".into());
        }
        if g.pos == 0 {
            if hdr.pc != p.start {
                return Err(format!("illegal interior macro entry: pc={} start={}", hdr.pc,p.start));
            }
            g.start = p.start;
            g.expected = p.len;
        }
        if hdr.pc != g.start + g.pos as u32 || p.start != g.start || p.len != g.expected {
            return Err("macro group disagrees with actual PC chronology".into());
        }
        for touch in a.ram.iter().flatten() {
            g.ram_accesses += 1;
            if touch.new.is_some() { g.writes += 1; }
            if let Some(entry) = g.ram.iter_mut().find(|e| e.addr == touch.addr) {
                if entry.current != touch.old {
                    return Err("chronological RAM overlay disagrees with V2 prestate".into());
                }
                if let Some(new) = touch.new { entry.current = new; }
            } else {
                g.ram.push(RamEntry { addr: touch.addr, before: touch.old,
                    current: touch.new.unwrap_or(touch.old) });
            }
        }
        if let Some(chunk) = a.tape {
            g.tape_reads += 1;
            g.tape.push(chunk);
        }
        g.pos += 1;
        m.microsteps += 1;
        if g.pos == g.expected { self.flush(); }
        Ok(())
    }

    fn flush(&mut self) {
        let g = &mut self.group;
        let m = &mut self.metrics;
        let len = g.pos;
        assert!(len > 0 && len == g.expected);
        g.ram.sort_unstable_by_key(|r| r.addr);
        g.addrs.extend(g.ram.iter().map(|r| r.addr));
        g.dirty.extend(g.ram.iter().filter(|r| r.current != r.before).map(|r| r.addr));
        g.tape.sort_unstable();
        g.tape.dedup();
        let baseline = Cost {
            code: len as u64 * individual(CODE_DEPTH_V2),
            ram: (g.ram_accesses + g.writes) * individual(MEM_DEPTH_V2),
            tape: g.tape_reads * individual(PROOF_TAPE_DEPTH_V2),
        };
        let (ram_old, ram_frontier) = union_cost(MEM_DEPTH_V2, &g.addrs);
        let (ram_new, _) = union_cost(MEM_DEPTH_V2, &g.dirty);
        let (tape, tape_frontier) = union_cost(PROOF_TAPE_DEPTH_V2, &g.tape);
        let code_parents = range_parents(CODE_DEPTH_V2,g.start,len);
        let candidate = if len == 1 {
            // No credit for unchanged singleton implementation.
            baseline
        } else {
            Cost { code: len as u64 + 2*code_parents, ram: ram_old + ram_new, tape }
        };
        assert!(candidate.total() <= baseline.total());
        m.dynamic_leaves += 1;
        *m.length_histogram.entry(len).or_default() += 1;
        if len > 1 { m.multi_microsteps += len as u64; }
        m.ram_accesses += g.ram_accesses;
        m.ram_writes += g.writes;
        m.tape_reads += g.tape_reads;
        m.ram_group_unique += g.addrs.len() as u64;
        m.ram_group_dirty += g.dirty.len() as u64;
        m.tape_group_unique += g.tape.len() as u64;
        // Counts for canonical union paths; even singleton Poseidon2W24 can
        // have a two-address union. These are structural statistics, not credits.
        m.ram_group_frontier_nodes += ram_frontier;
        m.tape_group_frontier_nodes += tape_frontier;
        m.code_group_frontier_nodes += code_parents + 1 - len as u64;
        m.baseline_blocks.add(baseline);
        m.candidate_blocks.add(candidate);
        m.max_candidate_blocks_per_leaf = m.max_candidate_blocks_per_leaf.max(candidate.total());
        m.max_ram_touched_per_leaf = m.max_ram_touched_per_leaf.max(g.addrs.len());
        m.max_tape_chunks_per_leaf = m.max_tape_chunks_per_leaf.max(g.tape.len());
        g.pos = 0;
        g.expected = 0;
        g.ram_accesses = 0;
        g.writes = 0;
        g.tape_reads = 0;
        g.ram.clear();
        g.addrs.clear();
        g.dirty.clear();
        g.tape.clear();
    }

    fn finish(self, steps: u64) -> Metrics {
        assert_eq!(self.group.pos,0,"incomplete macro at terminal");
        assert_eq!(self.metrics.microsteps,steps);
        assert_eq!(self.metrics.length_histogram.iter().map(|(k,n)| *k as u64 * *n).sum::<u64>(),steps);
        self.metrics
    }
}

#[test]
fn trace05c_static_plan_and_union_cost() {
    let instr = |pc:u32, sub_op:u8, next_pc:u32, branch_pc:u32| InstructionV2 {
        kind: MEM_KIND, sub_op, flags:0, aux:0, imm0:pc, imm1:0, next_pc, branch_pc,
    };
    let code = vec![
        instr(0,MTV2_MEM_LOAD,1,0),
        instr(1,MTV2_MEM_STORE,2,0),
        instr(2,MTV2_MEM_LOAD,3,0),
        instr(3,MTV2_BRANCH,4,1),
        instr(4,MTV2_MEM_LOAD,5,0),
        instr(5,MTV2_MEM_STORE,6,0),
        instr(6,MTV2_HALT,6,0),
    ];
    let p = static_plan(&code,16);
    assert_eq!(p,vec![
        Plan {start:0,len:1}, Plan {start:1,len:2}, Plan {start:1,len:2},
        Plan {start:3,len:1}, Plan {start:4,len:2}, Plan {start:4,len:2},
        Plan {start:6,len:1},
    ]);
    let b = static_plan_arm(&code,16,true);
    assert_eq!(b,vec![
        Plan {start:0,len:1}, Plan {start:1,len:3}, Plan {start:1,len:3},
        Plan {start:1,len:3}, Plan {start:4,len:2}, Plan {start:4,len:2},
        Plan {start:6,len:1},
    ]);
    let mut targeted_branch=code.clone();
    targeted_branch[3].branch_pc=3;
    assert_eq!(static_plan_arm(&targeted_branch,16,true)[3],Plan{start:3,len:1});
    // Every group is statically prescribed, with no non-final branch or
    // branch/explicit-jump destination entering a group's interior.
    for width in WIDTHS {
        let plan=static_plan_arm(&code,width,true);
        for (pc,inst) in code.iter().enumerate() {
            let p=plan[pc];
            assert!(p.len<=width);
            if pc+1 < p.start as usize+p.len {
                assert!(eligible(pc,inst));
            }
            let next=inst.next_pc as usize;
            if next<code.len() && next!=pc+1 {assert_eq!(plan[next].start as usize,next);}
            if inst.kind==MEM_KIND && inst.sub_op==MTV2_BRANCH {
                let target=inst.branch_pc as usize;
                if target<code.len(){assert_eq!(plan[target].start as usize,target);}
            }
        }
    }
    assert_eq!(parents(4,&[0,1]),4);
    assert_eq!(parents(4,&[0,15]),7);
    assert_eq!(union_cost(4,&[0,1]),(10,3));
    assert_eq!(union_cost(4,&[]),(0,0));
    for start in 0..32u32 {
        for len in 1..=32-start {
            let xs = (start..start+len).collect::<Vec<_>>();
            assert_eq!(range_parents(5,start,len as usize),parents(5,&xs));
        }
    }
}

#[test]
fn trace05c_real_locality() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixtures = root.join("fixtures/trace05a_gpu_cpu_parity");
    let prior: Value = serde_json::from_slice(
        &fs::read(root.join("receipts/trace05a_g1_v2_execution_parity.json")).unwrap()
    ).unwrap();
    let vk: CompactSparkVkJson = serde_json::from_slice(
        &fs::read(fixtures.join("spark_vk_compact.json")).unwrap()
    ).unwrap();
    let vk_sha = vk.vk_sha256_bytes().unwrap();
    assert_eq!(hex(&vk_sha),PINNED_VK);
    let spec = vk.to_verifier_spec(false);
    let program = compile_spark_verifier_program_v2(&spec,vk_sha,SHZ_K1_RELATION_ID_V2,SHZ_K1_PROFILE_ID_V2);
    assert_eq!(hex(&program.program_id),PINNED_PROGRAM);
    assert_eq!(hex(&program.descriptor.code_root),PINNED_CODE);
    let code = &program.rom.instructions[..program.rom.code_len];
    let terminal_arm = std::env::var_os("TRACE05CB_TERMINAL_BRANCH").is_some();
    let mut reports = Vec::new();
    for entry in prior["paired_cpu_gpu_v2_executions"].as_array().unwrap() {
        let label = entry["label"].as_str().unwrap();
        assert!(["shard0_cpu","shard0_gpu","shard1_cpu","shard1_gpu"].contains(&label));
        let shard = label.split('_').next().unwrap();
        let raw = fs::read(fixtures.join(format!("{label}_proof.bin"))).unwrap();
        let pi_raw = fs::read(fixtures.join(format!("{shard}_public_inputs.bin"))).unwrap();
        let proof_sha = hex(&Sha256::digest(&raw));
        let pi_sha = hex(&Sha256::digest(&pi_raw));
        assert_eq!(proof_sha,entry["proof_sha256"].as_str().unwrap());
        assert_eq!(pi_sha,entry["public_inputs_sha256"].as_str().unwrap());
        let pi = decode_bincode_public_inputs_u32(&pi_raw).unwrap();
        let mut cursor = std::io::Cursor::new(&raw);
        let proof: PoseidonProof<EF> = bincode::deserialize_from(&mut cursor).unwrap();
        assert_eq!(cursor.position() as usize,raw.len());
        let framed = frame_poseidon_spark_proof(&spec,&pi,&proof).unwrap();
        let tape = ProofTapeTree::from_framed(&framed);
        let mut profiles = WIDTHS.iter().map(|&w| Profile::new(code,w,false)).collect::<Vec<_>>();
        if terminal_arm { profiles.extend(WIDTHS.iter().map(|&w| Profile::new(code,w,true))); }
        let mut opcode = BTreeMap::<(u8,u8,u8),u64>::new();
        let started = Instant::now();
        let run = execute_program_v2_with_observer(
            &program,&pi,&tape,CapturePolicyV2::VerifyAllNative,
            |inst,hdr,regs,mem| {
                let a = accesses(inst,hdr,regs,mem)?;
                *opcode.entry(instruction_op_signature_v2(inst)).or_default() += 1;
                for profile in &mut profiles { profile.step(hdr,&a)?; }
                Ok(())
            }
        ).expect("observed V2 full native replay");
        let steps = run.summary.total_steps as u64;
        assert!(run.summary.accepted);
        assert_eq!(run.summary.native_self_check_failures,0);
        assert_eq!(steps,entry["total_steps"].as_u64().unwrap());
        let root_hex = hex(&run.summary.checkpoint_merkle_root);
        assert_eq!(root_hex,entry["checkpoint_merkle_root_hex"].as_str().unwrap());
        assert_eq!(opcode.values().sum::<u64>(),steps);
        let mut results = Vec::new();
        let mut baseline: Option<Cost> = None;
        let mut access_counts = None;
        for (i,profile) in profiles.into_iter().enumerate() {
            let m = profile.finish(steps);
            if let Some(b) = baseline { assert_eq!(b,m.baseline_blocks); }
            else { baseline = Some(m.baseline_blocks); }
            let counts = (m.ram_accesses,m.ram_writes,m.tape_reads);
            if let Some(b) = access_counts { assert_eq!(b,counts); }
            else { access_counts = Some(counts); }
            let leaf_ratio = steps as f64 / m.dynamic_leaves as f64;
            let block_ratio = m.baseline_blocks.total() as f64 / m.candidate_blocks.total() as f64;
            let baseline_total = m.baseline_blocks.total();
            let candidate_total = m.candidate_blocks.total();
            let mut result=json!({"metrics":m,"microstep_to_leaf_ratio":leaf_ratio,
                "authentication_sha_block_ratio":block_ratio,
                "baseline_sha_blocks_total":baseline_total,"candidate_sha_blocks_total":candidate_total});
            if terminal_arm {
                result["planner_arm"]=json!(if i<WIDTHS.len(){"conservative"}else{"terminal_branch"});
            }
            results.push(result);
        }
        let baseline_gates: u64 = run.summary.step_counts.iter().zip(NONFREE).map(|(n,g)| *n*g).sum();
        let histogram:Vec<_> = opcode.into_iter().map(|((kind,sub_op,variant),count)|
            json!({"kind":kind,"sub_op":sub_op,"variant":variant,"count":count})).collect();
        let report = json!({
            "label":label,"proof_sha256":proof_sha,"public_inputs_sha256":pi_sha,
            "checkpoint_merkle_root":root_hex,"steps":steps,
            "step_counts":run.summary.step_counts,"opcode_histogram":histogram,
            "baseline_generic_nonfree_gates":baseline_gates,
            "baseline_one_instance_ciphertext_bytes":baseline_gates*16,
            "wall_seconds":started.elapsed().as_secs_f64(),
            "native_self_check_failures":run.summary.native_self_check_failures,
            "width_profiles":results
        });
        println!("TRACE05C_LOCALITY_RESULT {}",serde_json::to_string(&report).unwrap());
        reports.push(report);
    }
    assert_eq!(reports.len(),4);
    let report = json!({
        "schema":if terminal_arm {"whir-trace05c/terminal-branch-locality/v1"} else {"whir-trace05c/real-locality-reference/v1"},
        "program_id":PINNED_PROGRAM,"code_root":PINNED_CODE,"vk_sha256":PINNED_VK,
        "fixture_runs":reports,
        "scope":"actual V2 chronology, static partition, optimistic RAM/ROM/tape authentication SHA blocks; excludes all macro circuit overhead and other state commitments",
        "macro_circuit_parity":false,"actual_garbling_reduction_verified":false,
        "formal_implementation_refinement":false,"production_ready":false
    });
    if let Some(out) = std::env::var_os("TRACE05C_LOCALITY_OUT") {
        fs::write(out,serde_json::to_string_pretty(&report).unwrap()+"\n").unwrap();
    }
}


// TRACE-05C-D: bounded dynamic paths. This arm allows internal branches.
// A fixed count of authenticated V2 microsteps defines the all-kind schedule,
// independent of proof data or a witness-selected length. The mem-only arm
// additionally stops at a kind boundary; a future verifier must authenticate
// that boundary, rather than trust an early-stop claim. Cost estimates charge
// real touched indices (including noncontiguous ROM PCs), and retain the sum
// of measured local gate counts as a path-specific concatenation reference.
// No dynamic selector, fused circuit, or on-chain schedule is implemented here.
#[derive(Default, Serialize)]
struct DynamicMetrics {
    arm: &'static str,
    width: usize,
    microsteps: u64,
    dynamic_leaves: u64,
    length_histogram: BTreeMap<usize,u64>,
    branch_microsteps: u64,
    nonmemory_microsteps: u64,
    groups_with_multiple_branches: u64,
    groups_crossing_kinds: u64,
    max_branches_per_group: u64,
    max_distinct_pcs: usize,
    max_ram_touched: usize,
    max_tape_chunks: usize,
    code_group_unique: u64,
    ram_group_unique: u64,
    ram_group_dirty: u64,
    tape_group_unique: u64,
    baseline_blocks: Cost,
    candidate_blocks: Cost,
    max_candidate_blocks_per_leaf: u64,
    baseline_concat_nonfree: u64,
    specialized_concat_nonfree: u64,
    max_baseline_concat_nonfree: u64,
    max_specialized_concat_nonfree: u64,
    groups_above_1gib_baseline_concat: u64,
    groups_above_1gib_specialized_concat: u64,
}

struct DynamicProfile {
    mem_only: bool,
    group: Group,
    pcs: Vec<u32>,
    branch_count: u64,
    kind_mask: u8,
    generic_nf: u64,
    specialized_nf: u64,
    schedule: Sha256,
    m: DynamicMetrics,
}

impl DynamicProfile {
    fn new(width:usize,mem_only:bool)->Self {
        assert!(WIDTHS.contains(&width));
        let mut schedule=Sha256::new();
        schedule.update(b"WHIR-TRACE-05C/dynamic-path/v1");
        schedule.update((width as u32).to_le_bytes());
        schedule.update([u8::from(mem_only)]);
        Self {mem_only,group:Group::default(),pcs:Vec::with_capacity(width),
            branch_count:0,kind_mask:0,generic_nf:0,specialized_nf:0,schedule,
            m:DynamicMetrics{arm:if mem_only{"bounded_mem_path"}else{"fixed_all_path"},width,..DynamicMetrics::default()}}
    }

    fn step(&mut self, inst:&InstructionV2,hdr:&VmHeaderV2,a:&Access,
        generic_nf:u64,specialized_nf:u64)->Result<(),String>{
        if u64::from(hdr.step_index)!=self.m.microsteps{return Err("dynamic coverage mismatch".into());}
        let singleton=self.mem_only&&inst.kind!=MEM_KIND;
        if singleton&&self.group.pos>0{self.flush();}
        let g=&mut self.group;
        self.pcs.push(hdr.pc);
        self.kind_mask|=1u8<<inst.kind;
        if inst.kind!=MEM_KIND{self.m.nonmemory_microsteps+=1;}
        if inst.kind==MEM_KIND&&inst.sub_op==MTV2_BRANCH{
            self.branch_count+=1;self.m.branch_microsteps+=1;
        }
        for t in a.ram.iter().flatten(){
            g.ram_accesses+=1;
            if t.new.is_some(){g.writes+=1;}
            if let Some(e)=g.ram.iter_mut().find(|e|e.addr==t.addr){
                if e.current!=t.old{return Err("dynamic chronological RAM mismatch".into());}
                if let Some(v)=t.new{e.current=v;}
            }else{g.ram.push(RamEntry{addr:t.addr,before:t.old,current:t.new.unwrap_or(t.old)});}
        }
        if let Some(t)=a.tape{g.tape_reads+=1;g.tape.push(t);}
        self.generic_nf+=generic_nf;
        self.specialized_nf+=specialized_nf;
        g.pos+=1;
        self.m.microsteps+=1;
        if g.pos==self.m.width||singleton{self.flush();}
        Ok(())
    }

    fn flush(&mut self){
        let g=&mut self.group;
        let m=&mut self.m;
        let len=g.pos;
        assert!(len>0&&len<=m.width);
        assert_eq!(self.pcs.len(),len);
        // Commit the actual sequence of PCs and canonical group boundary.
        self.schedule.update((m.microsteps-len as u64).to_le_bytes());
        self.schedule.update((len as u32).to_le_bytes());
        for pc in &self.pcs{self.schedule.update(pc.to_le_bytes());}
        self.pcs.sort_unstable();self.pcs.dedup();
        g.ram.sort_unstable_by_key(|e|e.addr);
        g.addrs.extend(g.ram.iter().map(|e|e.addr));
        g.dirty.extend(g.ram.iter().filter(|e|e.before!=e.current).map(|e|e.addr));
        g.tape.sort_unstable();g.tape.dedup();
        let baseline=Cost{code:len as u64*individual(CODE_DEPTH_V2),
            ram:(g.ram_accesses+g.writes)*individual(MEM_DEPTH_V2),
            tape:g.tape_reads*individual(PROOF_TAPE_DEPTH_V2)};
        let candidate=if len==1{baseline}else{Cost{
            code:union_cost(CODE_DEPTH_V2,&self.pcs).0,
            ram:union_cost(MEM_DEPTH_V2,&g.addrs).0+union_cost(MEM_DEPTH_V2,&g.dirty).0,
            tape:union_cost(PROOF_TAPE_DEPTH_V2,&g.tape).0,
        }};
        assert!(candidate.total()<=baseline.total());
        m.dynamic_leaves+=1;*m.length_histogram.entry(len).or_default()+=1;
        m.groups_with_multiple_branches+=u64::from(self.branch_count>1);
        m.groups_crossing_kinds+=u64::from(self.kind_mask.count_ones()>1);
        m.max_branches_per_group=m.max_branches_per_group.max(self.branch_count);
        m.max_distinct_pcs=m.max_distinct_pcs.max(self.pcs.len());
        m.max_ram_touched=m.max_ram_touched.max(g.addrs.len());
        m.max_tape_chunks=m.max_tape_chunks.max(g.tape.len());
        m.code_group_unique+=self.pcs.len() as u64;
        m.ram_group_unique+=g.addrs.len() as u64;
        m.ram_group_dirty+=g.dirty.len() as u64;
        m.tape_group_unique+=g.tape.len() as u64;
        m.baseline_blocks.add(baseline);m.candidate_blocks.add(candidate);
        m.max_candidate_blocks_per_leaf=m.max_candidate_blocks_per_leaf.max(candidate.total());
        m.baseline_concat_nonfree+=self.generic_nf;
        m.specialized_concat_nonfree+=self.specialized_nf;
        m.max_baseline_concat_nonfree=m.max_baseline_concat_nonfree.max(self.generic_nf);
        m.max_specialized_concat_nonfree=m.max_specialized_concat_nonfree.max(self.specialized_nf);
        m.groups_above_1gib_baseline_concat+=u64::from(16*self.generic_nf>1u64<<30);
        m.groups_above_1gib_specialized_concat+=u64::from(16*self.specialized_nf>1u64<<30);
        self.pcs.clear();self.branch_count=0;self.kind_mask=0;
        self.generic_nf=0;self.specialized_nf=0;
        g.pos=0;g.ram_accesses=0;g.writes=0;g.tape_reads=0;
        g.ram.clear();g.addrs.clear();g.dirty.clear();g.tape.clear();
    }

    fn finish(mut self,steps:u64)->(DynamicMetrics,String){
        if self.group.pos>0{self.flush();}
        assert_eq!(self.m.microsteps,steps);
        assert_eq!(self.m.length_histogram.iter().map(|(k,n)|*k as u64 * *n).sum::<u64>(),steps);
        if !self.mem_only{
            assert_eq!(self.m.dynamic_leaves,steps.div_ceil(self.m.width as u64));
        }else{
            assert_eq!(self.m.groups_crossing_kinds,0);
        }
        (self.m,hex(&self.schedule.finalize()))
    }
}

#[test]
#[ignore = "dedicated TRACE05CD multi-branch full replay; run with --ignored"]
fn trace05cd_dynamic_path(){
    let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixtures=root.join("fixtures/trace05a_gpu_cpu_parity");
    let prior:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace05c_real_locality.json")).unwrap()).unwrap();
    let cost_ref:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace05cb_opcode_specialization.json")).unwrap()).unwrap();
    let branch_ref:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace05cb_terminal_branch_locality.json")).unwrap()).unwrap();
    let vk:CompactSparkVkJson=serde_json::from_slice(&fs::read(fixtures.join("spark_vk_compact.json")).unwrap()).unwrap();
    let vk_sha=vk.vk_sha256_bytes().unwrap();assert_eq!(hex(&vk_sha),PINNED_VK);
    let spec=vk.to_verifier_spec(false);
    let program=compile_spark_verifier_program_v2(&spec,vk_sha,SHZ_K1_RELATION_ID_V2,SHZ_K1_PROFILE_ID_V2);
    assert_eq!(hex(&program.program_id),PINNED_PROGRAM);assert_eq!(hex(&program.descriptor.code_root),PINNED_CODE);
    let mut generic=NONFREE;
    generic[MEM_KIND as usize]=cost_ref["matched_generic_mem_execute_nonfree"].as_u64().unwrap();
    let mut specialized=[generic[MEM_KIND as usize];15];
    for row in cost_ref["families"].as_array().unwrap(){
        specialized[row["opcode"].as_u64().unwrap() as usize]=row["specialized_nonfree"].as_u64().unwrap();
    }
    let mut reports=Vec::new();
    for rec in prior["fixture_runs"].as_array().unwrap(){
        let label=rec["label"].as_str().unwrap();let shard=label.split('_').next().unwrap();
        let raw=fs::read(fixtures.join(format!("{label}_proof.bin"))).unwrap();
        let pi_raw=fs::read(fixtures.join(format!("{shard}_public_inputs.bin"))).unwrap();
        assert_eq!(hex(&Sha256::digest(&raw)),rec["proof_sha256"].as_str().unwrap());
        assert_eq!(hex(&Sha256::digest(&pi_raw)),rec["public_inputs_sha256"].as_str().unwrap());
        let pi=decode_bincode_public_inputs_u32(&pi_raw).unwrap();
        let mut cur=std::io::Cursor::new(&raw);
        let proof:PoseidonProof<EF>=bincode::deserialize_from(&mut cur).unwrap();
        assert_eq!(cur.position() as usize,raw.len());
        let framed=frame_poseidon_spark_proof(&spec,&pi,&proof).unwrap();
        let tape=ProofTapeTree::from_framed(&framed);
        let mut profiles=Vec::new();
        for width in WIDTHS{
            profiles.push(DynamicProfile::new(width,true));
            profiles.push(DynamicProfile::new(width,false));
        }
        let t=Instant::now();
        let run=execute_program_v2_with_observer(&program,&pi,&tape,CapturePolicyV2::VerifyAllNative,
            |inst,hdr,regs,mem|{
                let a=accesses(inst,hdr,regs,mem)?;
                let g=generic[inst.kind as usize];
                let s=if inst.kind==MEM_KIND{specialized[inst.sub_op as usize]}else{g};
                for p in &mut profiles{p.step(inst,hdr,&a,g,s)?;}
                Ok(())
            }).expect("bounded dynamic path profile");
        let steps=run.summary.total_steps as u64;
        assert!(run.summary.accepted);assert_eq!(run.summary.native_self_check_failures,0);
        assert_eq!(steps,rec["steps"].as_u64().unwrap());
        assert_eq!(hex(&run.summary.checkpoint_merkle_root),rec["checkpoint_merkle_root"].as_str().unwrap());
        let expected=cost_ref["weighted_fixtures"].as_array().unwrap().iter().find(|x|x["label"]==rec["label"]).unwrap();
        let baseline=&rec["width_profiles"][0]["metrics"]["baseline_blocks"];
        let expected_branches=rec["opcode_histogram"].as_array().unwrap().iter()
            .filter(|x|x["kind"].as_u64()==Some(5)&&x["sub_op"].as_u64()==Some(u64::from(MTV2_BRANCH)))
            .map(|x|x["count"].as_u64().unwrap()).sum::<u64>();
        let branch=branch_ref["fixture_runs"].as_array().unwrap().iter().find(|x|x["label"]==rec["label"]).unwrap();
        let mut result=Vec::new();
        for p in profiles{
            let (m,digest)=p.finish(steps);
            assert_eq!(serde_json::to_value(m.baseline_blocks).unwrap(),*baseline);
            assert_eq!(m.baseline_concat_nonfree,expected["baseline_nonfree"].as_u64().unwrap());
            assert_eq!(m.specialized_concat_nonfree,expected["specialized_nonfree"].as_u64().unwrap());
            assert_eq!(m.branch_microsteps,expected_branches);
            assert_eq!(m.nonmemory_microsteps,steps-run.summary.step_counts[MEM_KIND as usize]);
            let control=branch["width_profiles"].as_array().unwrap().iter().find(|x|
                x["planner_arm"]=="terminal_branch"&&x["metrics"]["width"].as_u64()==Some(m.width as u64)).unwrap();
            result.push(json!({"metrics":m,"schedule_sha256":digest,
                "leaf_ratio":steps as f64/m.dynamic_leaves as f64,
                "authentication_block_ratio":m.baseline_blocks.total() as f64/m.candidate_blocks.total() as f64,
                "max_generic_concat_ciphertext_bytes":16*m.max_baseline_concat_nonfree,
                "max_specialized_concat_ciphertext_bytes":16*m.max_specialized_concat_nonfree,
                "matched_terminal_branch_leaves":control["metrics"]["dynamic_leaves"],
                "matched_terminal_branch_sha_blocks":control["candidate_sha_blocks_total"]}));
        }
        let report=json!({"label":label,"steps":steps,"checkpoint_merkle_root":rec["checkpoint_merkle_root"],
            "proof_sha256":rec["proof_sha256"],"profiles":result,
            "native_self_check_failures":run.summary.native_self_check_failures,"wall_seconds":t.elapsed().as_secs_f64()});
        println!("TRACE05CD_PATH_RESULT {}",serde_json::to_string(&report).unwrap());reports.push(report);
    }
    assert_eq!(reports.len(),4);
    let receipt=json!({"schema":"whir-trace05c/bounded-dynamic-path-profile/v1","program_id":PINNED_PROGRAM,
        "code_root":PINNED_CODE,"vk_sha256":PINNED_VK,"fixture_runs":reports,
        "scope":"exact real native chronology and candidate path schedules; authentication SHA union count and path-specific concatenation estimates exclude dynamic selector, linkage and fused circuit overhead",
        "macro_circuit_parity":false,"actual_garbling_reduction_verified":false,
        "formal_implementation_refinement":false,"production_ready":false});
    if let Some(out)=std::env::var_os("TRACE05CD_PATH_OUT"){
        fs::write(out,serde_json::to_string_pretty(&receipt).unwrap()+"\n").unwrap();
    }
}
