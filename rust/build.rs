fn main() {
    // Generate UniFFI scaffolding from UDL file
    uniffi_build::generate_scaffolding("src/webrecon_core.udl")
        .expect("Failed to generate scaffolding");
}