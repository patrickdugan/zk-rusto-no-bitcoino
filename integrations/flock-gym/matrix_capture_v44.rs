// V44 diagnostics preserve the ordinary MatrixAssertion::check path.
#[cfg(feature = "hash-count")]
pub static PQGC_V44_MATRIX_ENABLE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "hash-count")]
pub static PQGC_V44_MATRIX_RECORD: std::sync::Mutex<Option<(Vec<F128>, F128)>> =
    std::sync::Mutex::new(None);

#[cfg(feature = "hash-count")]
pub fn pqgc_v44_matrix_capture(comb: &[F128], rhs: F128) {
    if PQGC_V44_MATRIX_ENABLE.load(std::sync::atomic::Ordering::Relaxed) {
        assert_eq!(comb.len(), 64);
        let mut record = PQGC_V44_MATRIX_RECORD.lock().unwrap();
        assert!(record.is_none());
        *record = Some((comb.to_vec(), rhs));
    }
}

impl CscCircuit {
    pub fn pqgc_v44_check_forward(&self, data: &[u8]) -> Result<usize, String> {
        let plan = PqgcDag::parse(data)?;
        if self.n_cols != PQGC_DAG_N { return Err("forward CSC width".into()); }
        let n = self.n_cols;
        let words = n / 64;
        let mut symbols = vec![0u64; (n + plan.gates.len()) * words];
        for i in 0..n { symbols[i * words + i / 64] = 1u64 << (i % 64); }
        for (i, &(a, b)) in plan.gates.iter().enumerate() {
            let dst = (n + i) * words;
            let a = a as usize * words;
            let b = b as usize * words;
            for k in 0..words { symbols[dst + k] = symbols[a + k] ^ symbols[b + k]; }
        }
        // Reconstruct each row form by scattering the actual owning CSC's
        // column supports. This is independent of the exported graph.
        for (ptr, rows, outputs) in [
            (&self.a_col_ptr, &self.a_rows, &plan.a),
            (&self.b_col_ptr, &self.b_rows, &plan.b),
        ] {
            if ptr.len() != n + 1 { return Err("forward CSC shape".into()); }
            let mut expected = vec![0u64; n * words];
            for col in 0..n {
                for &row in &rows[ptr[col] as usize..ptr[col + 1] as usize] {
                    let row = row as usize;
                    if row >= n { return Err("forward CSC row".into()); }
                    expected[row * words + col / 64] ^= 1u64 << (col % 64);
                }
            }
            for (row, &id) in outputs.iter().enumerate() {
                let want = &expected[row * words..(row + 1) * words];
                let valid = if id == PQGC_DAG_ZERO { want.iter().all(|&x| x == 0) }
                    else { let start = id as usize * words; symbols[start..start + words] == *want };
                if !valid { return Err(format!("forward symbolic row mismatch {row}")); }
            }
        }
        Ok(plan.gates.len())
    }

    pub fn pqgc_v44_check_dag(&self, data: &[u8]) -> Result<usize, String> {
        let plan = PqgcDag::parse(data)?;
        plan.certify(self)?;
        Ok(plan.gates.len())
    }

    pub fn pqgc_v44_check_rank(&self, data: &[u8]) -> Result<(usize, u64, u64), String> {
        let plan = PqgcRankPlan::parse(data)?;
        plan.certify(self)?;
        Ok((plan.width, plan.basis, plan.refs))
    }
}
