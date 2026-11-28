cat << EOF > src/qvm.rs
#![allow(clippy::all)]
#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(suspicious_runtime_symbol_definitions)]
#![allow(unsafe_op_in_unsafe_fn)]
#![allow(improper_ctypes)]

EOF

bindgen qvm-bindgen/wrapper.h --allowlist-item "KVM_.*" --allowlist-file ".*/qvm-hook/src/.*\\.h" >> src/qvm.rs
