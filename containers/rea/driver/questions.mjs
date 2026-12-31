// The questions Knight's driver asks REA 7.2.0, for each action a call may name. driver.mjs asks them, in this order.
//
// A question is the name of one of REA's tools and the inputs it is given, one entry for each time it is asked. Nothing of an input
// comes from the binary but an address REA itself listed, held to its form. A word that starts with $ is filled in by the driver:
//
//   $PATH        the file; $PATH.apk and the like the same file under a name with that ending, for a tool that goes by the name
//   $AT          the address the call names, or the function that is being asked about
//   $ARCH        the processor REA read in the file, for the tools that want it said
//   $FROM:name   the number of the answer the question `name` got in this run
//
// A question whose word cannot be filled in is not asked, and the driver's line says so. ../questions.yaml names every tool REA
// offers, these and the ones left out, each with its reason; tests/test_rea_questions.py holds the two files to each other and to
// REA's own list. Each tool here only reads, but for two of UNPACKING that write a package's files into a folder of the call's own. None starts the program, writes into it, uses a device, a browser or a network.

// Some tools give a list in pages. Each of those is asked for the largest page its form allows and for that one alone, so a longer list
// is cut, and REA's answer says where.
const page = (limit) => ({ limit });
const whole = { detail: "complete" };
const file = { path: "$PATH" };
const all = { ...file, ...whole };
const at = { procedure: "$AT" };
const place = { address: "$AT" };
const from = (name) => ({ kind: "retained-evidence", evidence_id: `$FROM:${name}` });

// Words a person looks for first, and nothing of them is a finding: what is found is where to read. Free text in a call is nothing
// the gate judges, so the lists are Knight's own, and `whole_program` gives every string and name there is.
const TEXTS = ["password", "passwd", "secret", "token", "api_key", "apikey", "private key", "authorization", "http://", "https://", "ssh-", "admin", "debug"];
const NAMES = ["auth", "login", "verify", "crypt", "license", "admin", "debug", "update"];
// The functions config/kb/ lists, as containers/ghidra/export/sinks.txt holds them; a test holds the two equal.
const SINKS = [
  "alloca", "calloc", "fprintf", "fread", "free", "gets", "malloc", "memcmp", "memcpy", "memmove", "printf", "read", "realloc", "reallocarray", "snprintf",
  "sprintf", "strcat", "strcmp", "strcpy", "strlen", "strncat", "strncmp", "strncpy", "strnlen", "syslog", "vfprintf", "vprintf", "vsnprintf", "vsprintf",
];
// The first bytes of tables a cipher or a hash cannot do without: AES, SHA-256 and MD5, as a little-endian program holds them.
const TABLES = ["637c777bf26b6fc53001672bfed7ab76", "982f8a4291443771cffbc0b5a5dbb5e9", "78a46ad756b7c7e8db702024eecebdc1"];
const INSTRUCTIONS = ["syscall", "sysenter", "int", "cpuid", "rdtsc", "svc", "mrs", "hvc", "smc"];
const VECTORS = [
  "armv6-m", "armv7-m", "armv7e-m", "armv8-m.base", "armv8-m.main", "armv8.1-m.main", "arm-a-r", "riscv", "avr", "m68k",
];
const FIRMWARE = ["arm-thumb", "arm-a32", "xtensa", "riscv32", "riscv64", "mips32le", "mips32be", "ppc32be", "arm64"];

// What is asked of every action that has Ghidra behind it, before its own questions: the two the driver reads its line from.
export const OPENING = Object.freeze(["open_binary", "binary_overview"]);

export const QUESTIONS = Object.freeze({
  // The two questions of the opening and no more.
  binary_overview: [],

  // Every list Ghidra has of the whole program.
  whole_program: [
    ["binary_session", [whole]],
    ["inspect_native_load_image", [whole]],
    ["list_documents", [{}]],
    ["list_segments", [{}]],
    ["list_procedures", [whole]],
    ["list_strings", [whole]],
    ["list_names", [whole]],
    ["inspect_native_dispatch_metadata", [{ max_records: 20000 }]],
    ["get_objc_classes", [{}]],
    ["get_objc_protocols", [{}]],
    ["analyze_swift_types", [{}]],
  ],

  // Each function in the order of its address, from the one the call names on: its code, its calls and what it touches. The list
  // names them, and what is asked of each is asked of all before the next question begins.
  functions: [
    ["list_procedures", [whole]],
    ["analyze_function", [{ ...at, ...whole }]],
    ["inspect_native_api", [at]],
    ["inspect_procedure_hardware_instructions", [{ ...at, hardware_architecture: "$ARCH" }]],
  ],

  // Everything there is to ask about one address.
  one_address: [
    ["resolve_containing_procedure", [{ ...place, ...whole }]],
    ["address_name", [place]],
    ["inspect_address_context", [place]],
    ["address_to_file_offset", [place]],
    ["read_bytes", [{ ...place, length: 4096, ...whole }]],
    ["xrefs", [{ ...place, ...whole }]],
    ["inspect_native_instruction", [place]],
    ["inspect_native_data_type", [place]],
    ["resolve_native_call_targets", [place]],
    ["procedure_address", [{ ...at, ...whole }]],
    ["procedure_info", [at]],
    ["analyze_function", [{ ...at, ...whole }]],
    ["procedure_pseudo_code", [{ ...at, ...whole }]],
    ["batch_decompile", [{ addresses: ["$AT"], ...whole }]],
    ["procedure_assembly", [at]],
    ["read_function_instructions", [at]],
    ["procedure_callers", [{ ...at, ...whole }]],
    ["procedure_callees", [{ ...at, ...whole }]],
    ["procedure_references", [{ ...at, direction: "incoming", ...whole }, { ...at, direction: "outgoing", ...whole }]],
    ["inspect_native_api", [at]],
    ["inspect_procedure_hardware_instructions", [{ ...at, hardware_architecture: "$ARCH" }]],
    ["trace_native_values", [{ ...at, ...page(5000) }]],
    ["get_call_graph", [{ ...place, direction: "forward", ...whole }, { ...place, direction: "backward", ...whole }]],
    ["trace_call_path", [{ start: "$AT", direction: "forward" }, { start: "$AT", direction: "backward" }]],
  ],

  // Knight's own words, looked up in the program.
  look_for: [
    ["search_strings", TEXTS.map((pattern) => ({ pattern, ...whole }))],
    ["search_procedures", NAMES.map((pattern) => ({ pattern, ...whole }))],
    ["find_xrefs_to_name", SINKS.map((name) => ({ name }))],
    ["trace_feature", TEXTS.map((query) => ({ query, ...whole }))],
    ["search_bytes", TABLES.map((pattern) => ({ pattern, ...page(1000) }))],
    ["search_instructions", INSTRUCTIONS.map((mnemonic) => ({ mnemonic, ...page(1000) }))],
  ],

  // What the file of one Linux, Windows or Mac program says of itself. A question for another kind than the file's is refused by REA.
  program_file: [
    ["inspect_binary_hardening", [file]],
    ["identify_native_toolchain", [file]],
    ["inspect_native_exports", [all]],
    ["inspect_native_initializers", [{ ...file, ...page(4096) }]],
    ["inspect_elf_dependencies", [all]],
    ["inspect_elf_notes", [file]],
    ["inspect_elf_debug_link", [file]],
    ["inspect_elf_unwind_ranges", [{ ...file, ...page(4096) }]],
    ["inspect_dwarf_units", [{ ...file, ...page(256) }]],
    ["inspect_kernel_module", [file]],
    ["inspect_pe_imports", [all]],
    ["inspect_pe_certificates", [file]],
    ["inspect_pe_resources", [all]],
    ["inspect_pe_load_config", [file]],
    ["inspect_pe_overlay", [file]],
    ["inspect_pe_unwind_ranges", [{ ...file, ...page(4096) }]],
    ["inspect_macho_function_starts", [{ ...file, ...page(4096) }]],
    ["inspect_go_binary", [{ ...all, include_string_literals: true }]],
    ["inspect_rust_binary", [all]],
    ["inspect_gpu_code_objects", [all]],
    ["inspect_uniffi_library", [all]],
    ["inspect_electron_fuses", [file]],
    ["inspect_managed_artifact", [all]],
    ["inspect_managed_members", [all]],
    ["inspect_managed_native_boundaries", [file]],
    ["inventory_managed_features", [all]],
    ["recover_protobuf_descriptors", [all]],
    ["project_managed_application_graph", [{ managed_artifact: from("inspect_managed_artifact") }]],
    ["audit_release_exposure", [file]],
    ["inspect_artifact", [all]],
    ["inspect_byte_entropy", [all]],
    ["inspect_file_strings", [all]],
  ],

  // A file of any other kind: a package, a firmware image, a saved record. Each question is asked, and REA refuses the ones of
  // another kind than the file's.
  other_file: [
    ["inspect_artifact", [all]],
    ["project_android_application_graph", [{ inventory_evidence: [from("inspect_artifact")] }]],
    ["project_apple_application_graph", [{ inventory_evidence: [from("inspect_artifact")] }]],
    ["project_harmony_application_graph", [{ inventory_evidence: [from("inspect_artifact")] }]],
    ["inspect_apk_signature", [{ path: "$PATH.apk", ...whole }]],
    ["identify_flutter_build", [{ path: "$PATH.apk" }]],
    ["inspect_dart_aot", [{ path: "$PATH.apk", ...whole }]],
    ["inspect_deb_package", [{ path: "$PATH.deb", ...whole }]],
    ["inspect_nuget_nupkg", [{ path: "$PATH.nupkg", ...whole }]],
    ["inspect_python_wheel", [{ path: "$PATH.whl", ...whole }]],
    ["inspect_vsix_package", [{ path: "$PATH.vsix", ...whole }]],
    ["inspect_python_pyc", [{ path: "$PATH.pyc", ...whole }]],
    ["inspect_erlang_beam", [{ path: "$PATH.beam", ...whole }]],
    ["inspect_v8_code_cache", [{ path: "$PATH.jsc" }]],
    ["analyze_javascript_application", [{ input_path: "$PATH.js", ...whole }, { input_path: "$PATH.asar", ...whole }]],
    ["inspect_maven_gradle_metadata", [{ path: "$PATH.xml" }, { path: "$PATH.module" }]],
    ["inspect_api_contract", [{ path: "$PATH.json", format: "openapi-json", ...whole }, { path: "$PATH.graphql", format: "graphql-sdl", ...whole }]],
    ["inspect_model_artifact", [{ ...all, hash: "full" }]],
    ["inspect_sqlite_database", [{ path: "$PATH.sqlite", schema_scope: "database" }]],
    ["inspect_evtx_archive", [{ path: "$PATH.evtx", ...whole }]],
    ["inspect_windows_shortcut", [{ path: "$PATH.lnk" }]],
    ["inspect_apple_ips", [{ path: "$PATH.ips" }]],
    ["inspect_playwright_trace", [{ path: "$PATH.zip", ...whole }]],
    ["inspect_web_network_capture", ["har", "mitmproxy", "saz", "qlog"].map((format) => ({ capture_path: `$PATH.${format}`, format }))],
    ["inspect_baml", [{ path: "$PATH.baml", ...whole }]],
    ["inspect_il2cpp_metadata", [{ path: "$PATH.dat", ...whole }]],
    ["inspect_labview_artifact", [{ path: "$PATH.vi", ...whole }]],
    ["inspect_evm_interface", ["raw", "hex"].map((encoding) => ({ ...all, encoding }))],
    ["inspect_devicetree", [{ path: "$PATH.dtb", ...whole }]],
    ["inspect_esp_nvs", [{ path: "$PATH.bin", ...whole }]],
    ["inspect_kernel_build_config", [{ ...file, ...page(4096) }]],
    ["inspect_uefi_firmware", [all]],
    ["inspect_uefi_nvram", [file]],
    ["inspect_firmware_architecture_candidates", [file]],
    // The place the image is loaded at is the address the call names. Which processor it is for is not known, so each is tried.
    ["inspect_firmware_vector_table", VECTORS.map((architecture) => ({ ...file, architecture, base_address: "$AT" }))],
    ["inspect_firmware_mmio", FIRMWARE.map((architecture) => ({ ...file, architecture, base_address: "$AT" }))],
    ["inspect_byte_entropy", [all]],
    ["inspect_file_strings", [all]],
  ],
});

/** What is asked for the action `unpack`, which takes the files out of a package or a firmware image. The package is opened by its path, naming no
 * engine. $OUT and $FIRMWARE are folders that do not exist yet, which REA makes; $MADE is $OUT once REA has made it. REA refuses the whole of a package
 * that holds one path leading out of it, and says nothing of a link it leaves out, so the driver holds what came out against what REA listed. $APP is the
 * folder of the first application among the files, $SAVED the first saved object in it and $MAIN its program; a question about one that is not there is not asked. */
export const UNPACK = "unpack";
export const UNPACKING = Object.freeze([
  ["open_binary", [file]],
  ["inspect_artifact", [all]],
  ["extract_artifact", [{ output_root: "$OUT", ...whole }]],
  ["inspect_desktop_application", [{ path: "$MADE", ...whole }]],
  ["inspect_oci_image_layout", [{ path: "$MADE", ...whole }]],
  ["extract_uefi_firmware", [{ path: "$PATH", output_directory: "$FIRMWARE", ...whole }]],
  // A Mac or iPhone application among the files. REA reads its folder on Linux as well; what wants a Mac's own programs stays out (../questions.yaml).
  ["open_bundle_resources", [{ path: "$APP" }]],
  ["decode_interface_builder", [{ detail: "$APP:complete" }]],
  ["inspect_keyed_archive", [{ path: "$SAVED", limit: 20000 }]],
  ["open_binary", [{ path: "$MAIN" }]],
  ["trace_dylib_resolution", [{ architecture: "$MAIN:arch" }]],
]);

/** The actions that open the file with Ghidra first. The others never start it. */
export const WITH_GHIDRA = Object.freeze(["binary_overview", "whole_program", "functions", "one_address", "look_for"]);
/** The actions that look at one program, so a file that holds none, or several, is refused before REA starts. */
export const OF_ONE_PROGRAM = Object.freeze([...WITH_GHIDRA, "program_file"]);
/** The actions that take an address: 0 names none. `one_address` wants one, and for `unpack` it is the place of the piece to begin at. */
export const TAKES_ADDRESS = Object.freeze(["functions", "one_address", "other_file", UNPACK]);

/** `value` with every $ word filled in from `words`, or undefined when one of them has nothing to put in. */
export function filled(value, words) {
  if (typeof value === "string") return value.startsWith("$") ? words(value) : value;
  if (Array.isArray(value)) {
    const made = value.map((one) => filled(one, words));
    return made.includes(undefined) ? undefined : made;
  }
  if (typeof value !== "object" || value === null) return value;
  const made = Object.entries(value).map(([key, one]) => [key, filled(one, words)]);
  return made.some(([, one]) => one === undefined) ? undefined : Object.fromEntries(made);
}
