import Lake
open Lake DSL

package whir_bitvm_formal where
  leanOptions := #[
    ⟨`autoImplicit, false⟩
  ]

@[default_target]
lean_lib WhirBitvmFormal where
  roots := #[
    `WhirBitvmFormal.QuinticMul,
    `WhirBitvmFormal.ModularBounds,
    `WhirBitvmFormal.SumcheckInterp,
    `WhirBitvmFormal.CanonicalCodec,
    `WhirBitvmFormal.StatementBinding,
    `WhirBitvmFormal.GateDispute,
    `WhirBitvmFormal.TraceBisection,
    `WhirBitvmFormal.TraceV2Refinement
  ]
