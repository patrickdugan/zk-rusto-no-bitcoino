import {createHash} from "node:crypto";
import {RS45} from "./ring_switch_program_v45.mjs";
import {MA46} from "./merged_assist_program_v46.mjs";

export const V44_ARCHIVE_COMMIT = "97bab2b49563a3455ca7ad919513113b9af82653";
export const V44_CONNECTED_NETLIST_SHA256 = "ff14b66736a474dd32c893af95383d798930bc375ceb0214d4b56fa100041007";
export const V44_ACCEPTANCE_BIT = 65994;

const shaJson = obj => createHash("sha256").update(JSON.stringify(obj) + "\n").digest("hex");

export const V44_OUTPUT_CONTRACT = {
  schema: "pqgc01b-neon-contract/v1",
  stage: "v44",
  input_bits: 165952,
  output_bits: 66123,
  acceptance_bit: 65994,
  predicate_bits: {
    transcript: 33861,
    zerocheck: 33862,
    matrix: 65993,
  },
  inherited_v44_netlist_sha256: V44_CONNECTED_NETLIST_SHA256,
};
export const V44_OUTPUT_CONTRACT_SHA256 = shaJson(V44_OUTPUT_CONTRACT);

export const STAGE1_OUTPUT_CONTRACT = {
  schema: "pqgc01b-neon-contract/v1",
  stage: "ring_switch",
  input_bits: RS45.connectedInputBits,
  output_bits: RS45.connectedOutputBits,
  parent_acceptance_bit: RS45.parentAcceptanceBit,
  acceptance_bit: RS45.outputOffsets.combinedAccept,
  predicate_bits: {
    ring_switch: RS45.outputOffsets.ringSwitchAccept,
  },
  claim_predicate_bits: {
    claim_eq_0: RS45.outputOffsets.claimEq0,
    claim_eq_1: RS45.outputOffsets.claimEq1,
  },
  preserved_v44_output_bits: 66123,
  new_external_input_bits: 0,
  exported_words: RS45.exportWords,
  input_contract_sha256: V44_OUTPUT_CONTRACT_SHA256,
};
export const STAGE1_OUTPUT_CONTRACT_SHA256 = shaJson(STAGE1_OUTPUT_CONTRACT);

export const STAGE2_OUTPUT_CONTRACT = {
  schema: "pqgc01b-neon-contract/v1",
  stage: "merged_assist",
  input_bits: MA46.connectedInputBits,
  output_bits: MA46.connectedOutputBits,
  parent_acceptance_bit: MA46.parentAcceptanceBit,
  acceptance_bit: MA46.outputOffsets.combinedAccept,
  predicate_bits: {
    merged: MA46.outputOffsets.mergedEq,
    assist: MA46.outputOffsets.assistAccept,
  },
  sub_predicate_bits: {
    anchor_eq: MA46.outputOffsets.anchorEq,
    multipoint_eq: MA46.outputOffsets.multipointEq,
  },
  preserved_stage1_output_bits: MA46.parentOutputBits,
  new_external_input_bits: 0,
  exported_words: MA46.exportWords,
  input_contract_sha256: STAGE1_OUTPUT_CONTRACT_SHA256,
};
export const STAGE2_OUTPUT_CONTRACT_SHA256 = shaJson(STAGE2_OUTPUT_CONTRACT);

export const STAGE3_OUTPUT_BITS = 133596; // 133332 + 8 flags + 256 computed_inner_claim bits
export const STAGE3_INPUT_BITS = 1361728;
export const STAGE3_OUTPUT_CONTRACT = {
  schema: "pqgc01b-neon-contract/v1",
  stage: "full_composition",
  input_bits: STAGE3_INPUT_BITS,
  output_bits: STAGE3_OUTPUT_BITS,
  parent_acceptance_bit: MA46.outputOffsets.combinedAccept,
  acceptance_bit: 133339,
  predicate_bits: {
    public_binding: 133337,
    transcript: 33861,
    zerocheck: 33862,
    matrix: 65993,
    ring_switch: 66125,
    merged: 132178,
    assist: 132177,
    inner_sum: 133332,
    merkle: 133336,
    parser: 133338,
  },
  merkle_level_bits: {
    merkle_l0: 133333,
    merkle_l1: 133334,
    merkle_l2: 133335,
  },
  computed_inner_claim_start_bit: 133340,
  computed_inner_claim_bits: 256,
  preserved_stage2_output_bits: 133332,
  new_external_advice_bits: 0,
  input_contract_sha256: STAGE2_OUTPUT_CONTRACT_SHA256,
  merkle_scope_qualification: "Retains the V26/V38 shared-top Merkle cap predicate: acceptance implies all original native cap equalities; converse requires absence of differing colliding BLAKE3 preimages.",
};
export const STAGE3_OUTPUT_CONTRACT_SHA256 = shaJson(STAGE3_OUTPUT_CONTRACT);
