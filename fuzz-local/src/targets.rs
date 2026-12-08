//! Fuzz targets: each takes untrusted bytes and drives the library entry
//! points the CLI and the MCP server call on them. A target returns
//! `Err(text)` only for a violated invariant; an error the parser reports
//! is the expected outcome for most inputs.
//!
//! This file is also compiled into the libFuzzer targets `fuzz/fuzz_targets/
//! deep_*.rs`, so both engines run the same code.
#![allow(dead_code)]

use std::{
    borrow::Cow,
    fs,
    io::Cursor,
    path::{Path, PathBuf},
};

use serde_json::Value;
use zword::{
    analysis::{self, Limits},
    annotations, artifact, classes, demangle_msvc, demangle_swift,
    discovery::{self, DiscoveryLimits},
    function_index::NameQuery,
    image::Image,
    instruction_window, interop, lookup, macho_fixups, macho_meta_query, native_preview,
    native_view, objc_types, onecall, pe_metadata, store, sweep, symbols, types,
};

use crate::common::{Scratch, checks};

pub struct Ctx {
    /// A canonical, empty directory the target may fill. Emptied between
    /// inputs by the worker.
    pub dir: PathBuf,
}

impl Ctx {
    pub fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, bytes).expect("writing scratch file");
        path
    }
    fn store(&self) -> PathBuf {
        let root = self.dir.join("store");
        fs::create_dir_all(&root).expect("creating store");
        root
    }
}

/// With `ZFUZZ_VERBOSE` set, say on stderr how each step ended: the way to
/// check that a target reaches the code it claims to.
fn seen<T, E: std::fmt::Display>(step: &str, result: Result<T, E>) -> Result<T, E> {
    static VERBOSE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *VERBOSE.get_or_init(|| std::env::var_os("ZFUZZ_VERBOSE").is_some()) {
        match &result {
            Ok(_) => eprintln!("  ok   {step}"),
            Err(error) => {
                let text: String = format!("{error:#}").chars().take(160).collect();
                eprintln!("  err  {step}: {text}")
            }
        }
    }
    result
}

fn seen_json(step: &str, result: anyhow::Result<Value>) -> anyhow::Result<Value> {
    if std::env::var_os("ZFUZZ_VERBOSE").is_some()
        && let Ok(value) = &result
    {
        let text: String = value.to_string().chars().take(220).collect();
        eprintln!("  ok   {step}: {text}");
        return result;
    }
    seen(step, result)
}

pub type Run = fn(&Ctx, &[u8]) -> Result<(), String>;

pub struct Target {
    pub name: Cow<'static, str>,
    pub run: Run,
    pub about: &'static str,
}

pub fn targets() -> Vec<Target> {
    let mut list = vec![
        Target {
            name: "native".into(),
            run: native,
            about: "PE/ELF/Mach-O without a store: kind, inspect, Image::open, mapped reads, discovery, entry graph, instruction windows, PE import/export/delay tables, chained fixups, ObjC/Swift metadata, fat slices, relocatable ELF/COFF layout, ar members",
        },
        Target {
            name: "session".into(),
            run: session,
            about: "the one-call path of CLI and MCP: import, function index, string index, find/list functions, decompile entry and discovered functions, xrefs, callers/callees, symbols, metadata, classes, in-binary DWARF, sweep prepare and a sweep slice",
        },
        Target {
            name: "preview".into(),
            run: preview,
            about: "native_preview entry and function previews (import, lift, SSA, pseudocode) and decompile-at",
        },
        Target {
            name: "debuginfo".into(),
            run: debuginfo,
            about: "types-load of a separate debug file (DWARF .debug or PDB) against a fixed valid binary; direct PDB reader",
        },
        Target {
            name: "demangle".into(),
            run: demangle,
            about: "Itanium, MSVC, Swift and Rust demanglers, ObjC type encodings, C declaration parser, on raw strings",
        },
        Target {
            name: "interop".into(),
            run: interop_text,
            about: "interop readers (Ghidra XML, IDC, MAP, nm, CSV) and the full dry-run import with prototype promotion against a fixed binary",
        },
        Target {
            name: "firmware".into(),
            run: firmware,
            about: "byte-slice readers: devicetree, IM4M, trust cache, XNU plist, RTKit, SEP, iBoot, raw firmware, LZVN, LZBITMAP, pbzx/xz, AEA, Apple Archive, decmpfs, Android resources, ISO9660, XDVDFS, XBE, PKG, SFO, TIM, VAG, XA, kernel fixups, thread starts, kernelcache query",
        },
        Target {
            name: "decode".into(),
            run: decode,
            about: "instruction decoders and lifters per architecture: the input is the code of a minimal ELF whose machine the first byte selects (x86-64, i386, AArch64, ARM, RISC-V, MIPS, PowerPC, SPARC, AVR, Xtensa); instruction windows, discovery, function graphs",
        },
        Target {
            name: "store".into(),
            run: store_files,
            about: "store and pack readers: a store built once from a fixed ELF (snapshot, indexes, native sweep in both pack layouts); each input replaces, overwrites or truncates one of its files, then snapshot, sweep page/ranges/integrity, function pages, graph loads, stored packs, symbols and the one-call readers run",
        },
        Target {
            name: "leb".into(),
            run: leb,
            about: "byte readers without a container: ULEB128 runs, the dyld/Mach-O export trie walker, the opcode fixup decoder, PLT/stub scanners",
        },
        Target {
            name: "types_debug_elf".into(),
            run: types_debug_elf,
            about: "a sample's own DWARF (compressed sections included, through the object crate): import, load_debug_info from the binary itself, decompile main",
        },
        Target {
            name: "lzfse".into(),
            run: lzfse,
            about: "LZFSE/LZVN/LZBITMAP decoders behind decmpfs (inline types 7, 11, 13) and the IM4P plaintext decoder (bvx2/complzss payloads)",
        },
        Target {
            name: "arm_decode".into(),
            run: arm_decode,
            about: "AArch64, ARM and Thumb decoding and formatting (yaxpeax-arm and the zword decoders) at every 2/4-byte offset of the input, as code of a minimal ELF",
        },
        Target {
            name: "xml_plist".into(),
            run: xml_plist,
            about: "XML property list readers: build manifest plist, XNU plist",
        },
        Target {
            name: "source_rust".into(),
            run: source_rust,
            about: "Rust source indexing: import a one-file source tree, build the symbol index (the source_rust parser), page symbols",
        },
        Target {
            name: "zip_member".into(),
            run: zip_member,
            about: "zip archive members: inspect, member search, APK DEX members, materialize the first members",
        },
        Target {
            name: "real".into(),
            run: real,
            about: "tests/common check_real: every in-tree invariant check that applies to the detected kind",
        },
    ];
    for family in checks::families() {
        list.push(Target {
            name: format!("fam-{}", family.name).into(),
            run: family_run,
            about: "in-tree invariant check of this parser family (tests/common/checks.rs)",
        });
    }
    list
}

thread_local! {
    static FAMILY: std::cell::RefCell<Option<(String, checks::Family, Scratch)>> =
        const { std::cell::RefCell::new(None) };
}

static FAMILY_NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Remember which in-tree family a `fam-*` target runs.
pub fn select_family(target: &str) {
    if let Some(name) = target.strip_prefix("fam-") {
        let _ = checks::family_named(name);
        let _ = FAMILY_NAME.set(name.to_owned());
    }
}

fn family_run(_: &Ctx, bytes: &[u8]) -> Result<(), String> {
    FAMILY.with(|slot| {
        let mut slot = slot.borrow_mut();
        let name = FAMILY_NAME.get().expect("family selected").clone();
        if slot.as_ref().is_none_or(|(have, _, _)| *have != name) {
            *slot = Some((
                name.clone(),
                checks::family_named(&name),
                Scratch::new(&format!("zfuzz-{name}")),
            ));
        }
        let (_, family, scratch) = slot.as_ref().expect("family just set");
        (family.check)(scratch, bytes).map(|_| ())?;
        if let Some((fixup, _)) = family.fixup {
            let mut repaired = bytes.to_vec();
            fixup(&mut repaired);
            (family.check)(scratch, &repaired).map(|_| ())?;
        }
        Ok(())
    })
}

fn real(_: &Ctx, bytes: &[u8]) -> Result<(), String> {
    thread_local! {
        static SCRATCH: Scratch = Scratch::new("zfuzz-real");
    }
    SCRATCH.with(|scratch| checks::check_real(scratch, bytes).map(|_| ()))
}

const DISCOVERY: DiscoveryLimits = DiscoveryLimits {
    max_candidates: 256,
    max_instructions: 8_000,
    max_scan_bytes: 16_384,
};

fn metadata_kinds() -> &'static [&'static str] {
    &[
        "summary",
        "classes",
        "categories",
        "protocols",
        "selectors",
        "swift_types",
        "swift_protocols",
        "swift_conformances",
    ]
}

fn image_surface(image: &Image) {
    for segment in image.info.segments.iter().take(64) {
        let _ = image.read_mapped_prefix(segment.address, 64);
        let _ = image.read_mapped_bytes(segment.address.wrapping_add(segment.memory_size), 16);
        let _ = image.read_mapped_bytes(segment.address.wrapping_sub(1), 32);
        let _ = image.is_executable_address(segment.address);
        let _ = instruction_window::instructions_at(image, segment.address, 8);
    }
    if let Some(entry) = image.info.entry {
        let _ = image.read_code(entry, 64);
        let _ = instruction_window::instructions_at(image, entry, 32);
        if image.is_executable_address(entry) && analysis::supports(image) {
            let _ = analysis::analyze_function(
                image,
                entry,
                Limits {
                    max_instructions: 2_000,
                    max_blocks: 256,
                },
            );
        }
    }
    let found = discovery::discover(image, DISCOVERY);
    for candidate in found.candidates.iter().take(3) {
        let _ = instruction_window::instructions_at(image, candidate.address, 16);
        if analysis::supports(image) {
            let _ = analysis::analyze_function(
                image,
                candidate.address,
                Limits {
                    max_instructions: 1_000,
                    max_blocks: 128,
                },
            );
        }
    }
    if let Some(table) = image.macho_fixups() {
        let _ = macho_fixups::bound_slots(&table, 64);
        let (pointers, _) = macho_fixups::code_pointers(image, 64);
        let _ = pointers.len();
        for segment in image.info.segments.iter().take(8) {
            let _ = macho_fixups::fixed_pointer(image, segment.address);
        }
    }
    if let Ok(Some(metadata)) = macho_meta_query::read_image(image) {
        for kind in metadata_kinds() {
            let request = macho_meta_query::Request {
                kind: (*kind).to_owned(),
                limit: 16,
                ..Default::default()
            };
            let _ = macho_meta_query::answer("fuzz", &metadata, &request);
        }
        // The first class, type and selector by name: the detail kinds.
        let class = metadata
            .objc
            .classes
            .first()
            .and_then(|class| class.name.clone());
        for (kind, name) in [("class", class.clone()), ("senders", class)] {
            let request = macho_meta_query::Request {
                kind: kind.to_owned(),
                name,
                limit: 16,
                ..Default::default()
            };
            let _ = macho_meta_query::answer("fuzz", &metadata, &request);
        }
    }
}

fn native(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    let path = ctx.file("input.bin", bytes);
    let _ = artifact::kind(&path);
    let _ = artifact::inspect_page(&path, 0, 16);
    if let Ok(image) = Image::open(&path) {
        image_surface(&image);
    }
    let _ = pe_metadata::read_imports(&path, 0, 64);
    let _ = pe_metadata::read_exports(&path, 0, 64);
    let _ = pe_metadata::delay_imports(&path, 0, 64);
    for index in 0..2 {
        if let Ok((image, _)) = Image::open_macho_slice(&path, index) {
            image_surface(&image);
        }
    }
    let _ = macho_fixups::decode_bytes(bytes);
    let digest = "0".repeat(64);
    let _ = zword::elf_rel::unsupported_reason(bytes);
    let _ = zword::elf_rel::layout(bytes, &digest);
    if let Some(kind) = zword::coff_obj::probe(bytes, bytes.len() as u64) {
        let _ = zword::coff_obj::unsupported_reason(kind);
        let _ = zword::coff_obj::layout(bytes, &digest);
    }
    let _ = zword::image::relocatable_object(&path);
    if zword::ar_archive::has_magic(bytes)
        && let Ok(mut file) = fs::File::open(&path)
    {
        let _ = zword::ar_archive::page(&mut file, 0, 16);
        for index in 0..3 {
            let _ = zword::ar_archive::member(&mut file, index);
        }
    }
    let _ = zword::ar_archive::import_declaration(bytes);
    let _ = zword::sweep::input_notes(&path);
    let _ = zword::sweep::unsupported_input(&path);
    Ok(())
}

/// Addresses named anywhere in a JSON answer, in document order.
fn addresses(value: &Value, out: &mut Vec<u64>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                if matches!(key.as_str(), "address" | "entry" | "start")
                    && let Some(text) = value.as_str()
                    && let Some(hex) = text.strip_prefix("0x")
                    && let Ok(address) = u64::from_str_radix(hex, 16)
                {
                    out.push(address);
                }
                addresses(value, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| addresses(item, out)),
        _ => {}
    }
}

struct Imported {
    root: PathBuf,
    binary_id: String,
}

fn import(ctx: &Ctx, bytes: &[u8]) -> Option<Imported> {
    let path = ctx.file("input.bin", bytes);
    let root = ctx.store();
    let target = seen("import_path", onecall::import_path(&root, &path, 1 << 30)).ok()?;
    Some(Imported {
        root,
        binary_id: target.binary_id,
    })
}

fn with_session<T>(imported: &Imported, task: impl FnOnce(&onecall::Session<'_>) -> T) -> T {
    let root = &imported.root;
    let binary_id = &imported.binary_id;
    let open = || {
        let snapshot = store::open_snapshot(root, binary_id)?;
        let image = lookup::open_image(&snapshot, |path| {
            native_view::ImageSource::resolve_in_store(root, path)
        })?;
        Ok((snapshot, image))
    };
    let mut session = onecall::Session::new(root, binary_id, &open);
    // Preparation runs to completion in this thread: no background build
    // outlives the input, and a hang is a hang.
    session.budget = onecall::Budget::unbounded();
    task(&session)
}

fn writer() -> annotations::tools::Writer {
    annotations::tools::Writer {
        by: annotations::Source::Agent,
        author: None,
        expected_revision: None,
    }
}

fn session(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    let Some(imported) = import(ctx, bytes) else {
        return Ok(());
    };
    let (root, binary_id) = (&imported.root, &imported.binary_id);
    with_session(&imported, |session| {
        let _ = seen_json("session.prepare", session.prepare(true));
        let _ = seen_json(
            "onecall::function_coverage",
            onecall::function_coverage(session),
        );
        let mut found = Vec::new();
        if let Ok(listing) = onecall::list_functions(
            session,
            &onecall::FunctionListing {
                offset: 0,
                limit: 16,
                named_only: false,
                from: None,
            },
        ) {
            addresses(&listing, &mut found);
        }
        let options = onecall::DecompileOptions {
            max_bytes: 16_384,
            ..Default::default()
        };
        let _ = seen_json(
            "onecall::decompile_image_entry",
            onecall::decompile_image_entry(session, options),
        );
        found.dedup();
        for (index, address) in found.iter().take(3).enumerate() {
            let subject = onecall::Subject::Address(*address);
            let _ = seen_json(
                "onecall::decompile",
                onecall::decompile(
                    session,
                    &subject,
                    onecall::DecompileOptions {
                        with_evidence: index == 0,
                        ..options
                    },
                ),
            );
            let _ = seen_json(
                "onecall::function_at",
                onecall::function_at(session, *address),
            );
            let _ = seen_json("onecall::xrefs", onecall::xrefs(session, &subject, 0, 16));
            let _ = seen_json(
                "onecall::call_graph",
                onecall::call_graph(session, &subject, true, 0, 16),
            );
            let _ = seen_json(
                "onecall::call_graph",
                onecall::call_graph(session, &subject, false, 0, 16),
            );
        }
        let _ = seen_json(
            "onecall::decompile",
            onecall::decompile(session, &onecall::Subject::Name("main".into()), options),
        );
        let _ = seen_json(
            "onecall::find_function",
            onecall::find_function(
                session,
                &NameQuery {
                    text: "a".into(),
                    contains: true,
                    ignore_case: true,
                },
                0,
                16,
            ),
        );
        let _ = seen_json(
            "onecall::find_string",
            onecall::find_string(
                session,
                &onecall::StringSearch {
                    text: "e".into(),
                    ignore_case: true,
                    exact: false,
                },
                0,
                8,
                32,
            ),
        );
        for kind in metadata_kinds() {
            let request = macho_meta_query::Request {
                kind: (*kind).to_owned(),
                limit: 16,
                ..Default::default()
            };
            let _ = seen_json("onecall::metadata", onecall::metadata(session, &request));
        }
        let _ = seen_json(
            "classes::tools::list_classes",
            classes::tools::list_classes(session, None, 0, 16, onecall::Detail::Full),
        );
        let _ = seen_json(
            "types::debug::load_debug_info",
            types::debug::load_debug_info(
                session,
                &types::debug::Load {
                    path: None,
                    force: true,
                    replace: false,
                    dry_run: true,
                },
                &writer(),
            ),
        );
    });
    for view in [symbols::SymbolView::All, symbols::SymbolView::Dynamic] {
        let _ = seen(
            "symbols::page",
            symbols::page(
                root,
                binary_id,
                &symbols::SymbolQuery {
                    view,
                    name_contains: None,
                    ignore_case: false,
                },
                0,
                64,
            ),
        );
    }
    if let Ok(progress) = seen(
        "prepare_sweep",
        sweep::prepare_sweep(root, binary_id, DISCOVERY),
    ) {
        let _ = seen(
            "sweep::run_sweep_slice",
            sweep::run_sweep_slice(root, binary_id, &progress.sweep_id, 6),
        );
        let _ = seen(
            "sweep::read_sweep_page",
            sweep::read_sweep_page(root, binary_id, &progress.sweep_id, 0, 8),
        );
        let _ = sweep::read_sweep_ranges(root, binary_id, &progress.sweep_id, 0, 8);
    }
    Ok(())
}

fn preview(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    let path = ctx.file("input.bin", bytes);
    let root = ctx.store();
    let limits = native_preview::PreviewLimits::default();
    let entry = seen(
        "preview_native_entry",
        native_preview::preview_native_entry(&path, &root, 1 << 30, limits),
    );
    let mut found = Vec::new();
    if let Ok(preview) = &entry
        && let Ok(value) = serde_json::to_value(preview)
    {
        addresses(&value, &mut found);
    }
    if let Ok(image) = Image::open(&path) {
        let discovered = discovery::discover(&image, DISCOVERY);
        found.extend(discovered.candidates.iter().take(6).map(|c| c.address));
        found.extend(image.info.segments.iter().take(2).map(|s| s.address));
    }
    found.sort_unstable();
    found.dedup();
    found.truncate(6);
    if !found.is_empty() {
        let _ = seen(
            "native_preview::preview_native_functions",
            native_preview::preview_native_functions(&path, &root, 1 << 30, &found, limits, None),
        );
    }
    let _ = seen_json(
        "onecall::preview_function_inventory",
        onecall::preview_function_inventory(
            &root,
            &path,
            1 << 30,
            &onecall::FunctionListing {
                offset: 0,
                limit: 16,
                named_only: false,
                from: None,
            },
        ),
    );
    if let Some(imported) = import(ctx, bytes) {
        for address in found.iter().take(2) {
            let _ = seen(
                "lookup::decompile_at",
                lookup::decompile_at(&imported.root, &imported.binary_id, *address, 64, || {
                    lookup::open_image_in_store(&imported.root, &imported.binary_id)
                }),
            );
        }
    }
    Ok(())
}

/// `(e_machine, 64-bit, big-endian)` of every decoder an ELF can select.
const MACHINES: &[(u16, bool, bool)] = &[
    (62, true, false),   // x86-64
    (3, false, false),   // i386
    (183, true, false),  // AArch64
    (40, false, false),  // ARM
    (243, true, false),  // RISC-V 64
    (243, false, false), // RISC-V 32
    (8, false, false),   // MIPS little-endian
    (8, false, true),    // MIPS big-endian
    (8, true, true),     // MIPS64
    (20, false, true),   // PowerPC
    (21, true, true),    // PowerPC64
    (21, true, false),   // PowerPC64 little-endian
    (2, false, true),    // SPARC
    (43, true, true),    // SPARC v9
    (83, false, false),  // AVR
    (94, false, false),  // Xtensa
];

fn decode(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    let Some((&selector, code)) = bytes.split_first() else {
        return Ok(());
    };
    let (machine, wide, big) = MACHINES[selector as usize % MACHINES.len()];
    let code = &code[..code.len().min(16 * 1024)];
    if code.is_empty() {
        return Ok(());
    }
    let elf = crate::common::corpus::elf_sectionless(wide, big, machine, code);
    let path = ctx.file("code.elf", &elf);
    let Ok(image) = seen("Image::open", Image::open(&path)) else {
        return Ok(());
    };
    let limits = Limits {
        max_instructions: 4_000,
        max_blocks: 512,
    };
    for segment in image.info.segments.iter().take(4) {
        let _ = seen(
            "instructions_at",
            instruction_window::instructions_at(&image, segment.address, 64),
        );
        for offset in [1u64, 2, 4, 6] {
            let _ = instruction_window::instructions_at(&image, segment.address + offset, 16);
        }
    }
    if let Some(entry) = image.info.entry
        && analysis::supports(&image)
    {
        let _ = analysis::analyze_function(&image, entry, limits);
    }
    let found = discovery::discover(&image, DISCOVERY);
    for candidate in found.candidates.iter().take(4) {
        if analysis::supports(&image) {
            let _ = analysis::analyze_function(&image, candidate.address, limits);
        }
    }
    // The lifter, SSA and pseudocode for the same code.
    let root = ctx.store();
    let _ = seen(
        "preview_native_entry",
        native_preview::preview_native_entry(&path, &root, 1 << 30, Default::default()),
    );
    Ok(())
}

/// Entry point for a libFuzzer target (`fuzz/fuzz_targets/deep_*.rs`):
/// run `name` on `data` in a scratch directory that lives as long as the
/// process. An invariant violation panics, which libFuzzer records.
pub fn libfuzzer(name: &'static str, data: &[u8]) {
    thread_local! {
        static STATE: std::cell::RefCell<Option<(Run, Ctx)>> =
            const { std::cell::RefCell::new(None) };
    }
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        let (run, ctx) = state.get_or_insert_with(|| {
            let run = targets()
                .into_iter()
                .find(|target| target.name == name)
                .unwrap_or_else(|| panic!("unknown target {name}"))
                .run;
            let dir = std::env::temp_dir().join(format!("zfuzz-lf-{name}-{}", std::process::id()));
            fs::create_dir_all(&dir).expect("creating scratch directory");
            let dir = dir.canonicalize().expect("resolving scratch directory");
            (
                run,
                Ctx {
                    dir: dir.join("case"),
                },
            )
        });
        let _ = fs::remove_dir_all(&ctx.dir);
        fs::create_dir_all(&ctx.dir).expect("creating case directory");
        if let Err(violation) = run(ctx, data) {
            panic!("{name}: invariant violated: {violation}");
        }
    });
}

fn fixture(relative: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(relative);
    fs::read(&path).unwrap_or_else(|error| panic!("reading fixture {}: {error}", path.display()))
}

fn debuginfo(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    thread_local! {
        static ELF: Vec<u8> = fixture("tests/fixtures/types/dwarf/c_gcc_dwarf4_O0.elf");
        static PE: Vec<u8> = fixture("tests/fixtures/types/pdb/t64.exe");
    }
    let is_pdb = bytes.starts_with(b"Microsoft C/C++");
    if is_pdb {
        let limits = types::model::DebugLimits::default();
        let _ = types::pdb::identity(bytes);
        let info = types::pdb::read(bytes, None, types::pdb::Machine::Other, &limits);
        let _ = info.format;
    }
    let base = if is_pdb {
        PE.with(|bytes| bytes.clone())
    } else {
        ELF.with(|bytes| bytes.clone())
    };
    let debug_file = ctx.file("input.debug", bytes);
    let Some(imported) = import(ctx, &base) else {
        return Err("the fixed base binary did not import".into());
    };
    with_session(&imported, |session| {
        let _ = seen_json(
            "types::debug::load_debug_info",
            types::debug::load_debug_info(
                session,
                &types::debug::Load {
                    path: Some(debug_file.clone()),
                    force: true,
                    replace: true,
                    dry_run: false,
                },
                &writer(),
            ),
        );
        // With the types stored, decompile shows them: the presenter reads
        // what the loader wrote.
        let _ = seen_json(
            "onecall::decompile",
            onecall::decompile(
                session,
                &onecall::Subject::Name("main".into()),
                Default::default(),
            ),
        );
    });
    Ok(())
}

fn demangle(_: &Ctx, bytes: &[u8]) -> Result<(), String> {
    let text = String::from_utf8_lossy(bytes);
    for line in text.split('\n').take(8) {
        let _ = symbols::demangle(line);
        let _ = demangle_swift::is_swift_symbol(line);
        let _ = demangle_swift::demangle(line);
        let _ = demangle_msvc::qualified_name(line);
        let _ = classes::demangle::itanium_type(line);
        let _ = classes::demangle::itanium_symbol(line);
        let _ = classes::demangle::msvc_type_descriptor(line);
        let _ = objc_types::decode(line);
        let _ = objc_types::method_types(line);
        let _ = objc_types::method_signature(false, "a:b:", line);
        let _ = objc_types::selector_arguments(line);
        let _ = macho_meta_query::parse_method_name(line);
        let _ = onecall::parse_subject(line);
        let _ = zword::objc::class_symbol_name(line);
    }
    let _ = demangle_swift::demangle_type(bytes, 0x1000, None);
    let _ = demangle_swift::mangled_name_length(bytes);
    let abi = types::model::Abi::SYSV_X86_64;
    let _ = types::c::parse(&text, &abi, &types::c::NoTypes, Default::default());
    let _ = types::c::parse_type(&text, &abi, &types::c::NoTypes);
    Ok(())
}

fn interop_text(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    thread_local! {
        static ELF: Vec<u8> = fixture("tests/fixtures/types/dwarf/c_gcc_dwarf4_O0.elf");
    }
    let head = &bytes[..bytes.len().min(4096)];
    let detected = interop::detect(head);
    for format in [
        interop::model::Format::GhidraXml,
        interop::model::Format::Idc,
        interop::model::Format::Map,
        interop::model::Format::Symbols,
        interop::model::Format::Csv,
    ] {
        let _ = interop::parse(format, Cursor::new(bytes), 16 << 20);
    }
    let _ = detected;
    let file = ctx.file("input.txt", bytes);
    let base = ELF.with(|bytes| bytes.clone());
    let Some(imported) = import(ctx, &base) else {
        return Err("the fixed base binary did not import".into());
    };
    with_session(&imported, |session| {
        let args = interop::cli::ImportArgs {
            file: file.clone(),
            format: None,
            dry_run: false,
            image_base: None,
            on_conflict: "overwrite".into(),
            allow_other_binary: true,
            keep_observed: true,
            types: "apply".into(),
            by: "agent".into(),
            expected_revision: None,
        };
        let _ = seen_json("interop::cli::import", interop::cli::import(session, &args));
        // What the import stored is rendered again on export.
        for format in [
            interop::model::Format::IdaPython,
            interop::model::Format::GhidraScript,
        ] {
            let _ = seen_json(
                "interop::cli::export_page",
                interop::cli::export_page(session, format, 0, None),
            );
        }
    });
    Ok(())
}

/// A store built once per process: the directory to copy, its binary and
/// sweep, the files in it (sorted, relative), and the function addresses
/// the sweep published.
struct BuiltStore {
    pristine: PathBuf,
    binary_id: String,
    sweep_id: String,
    files: Vec<PathBuf>,
    addresses: Vec<u64>,
}

fn build_store(dir: &Path) -> Result<BuiltStore, String> {
    let fail = |step: &'static str| {
        move |error: anyhow::Error| format!("building the store: {step}: {error:#}")
    };
    let root = dir.join("pristine");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).map_err(|error| format!("creating {}: {error}", root.display()))?;
    let source = dir.join("base.elf");
    fs::write(
        &source,
        fixture("tests/fixtures/types/dwarf/c_gcc_dwarf4_O0.elf"),
    )
    .map_err(|error| format!("writing {}: {error}", source.display()))?;
    let snapshot = store::snapshot_input(&source, &root, 1 << 30).map_err(fail("snapshot"))?;
    let binary_id = snapshot.binary_id.clone();
    let prepared =
        sweep::prepare_sweep(&root, &binary_id, DISCOVERY).map_err(fail("prepare_sweep"))?;
    let sweep_id = prepared.sweep_id.clone();
    {
        // The first function as pack files in its directory (the older
        // layout), the rest in batch containers.
        let mut runner =
            sweep::SweepRunner::open(&root, &binary_id, &sweep_id).map_err(fail("runner"))?;
        runner.use_function_files();
        let open = || Image::open(&store::open_snapshot(&root, &binary_id)?);
        runner.run(1, open).map_err(fail("first slice"))?;
    }
    for _ in 0..256 {
        let progress =
            sweep::run_sweep_slice(&root, &binary_id, &sweep_id, 8).map_err(fail("sweep slice"))?;
        if progress.pending == 0 {
            break;
        }
    }
    let imported = Imported {
        root: root.clone(),
        binary_id: binary_id.clone(),
    };
    with_session(&imported, |session| {
        let _ = session.prepare(true);
    });
    let rows =
        sweep::read_sweep_page(&root, &binary_id, &sweep_id, 0, 64).map_err(fail("sweep page"))?;
    let addresses = rows
        .entries
        .iter()
        .filter_map(|entry| entry.result.as_ref().map(|result| result.address))
        .take(8)
        .collect();
    let mut files = Vec::new();
    fn walk(base: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                walk(base, &path, out);
            } else if let Ok(relative) = path.strip_prefix(base) {
                out.push(relative.to_path_buf());
            }
        }
    }
    walk(&root, &root, &mut files);
    files.sort();
    if files.is_empty() {
        return Err("building the store: no files".into());
    }
    Ok(BuiltStore {
        pristine: root,
        binary_id,
        sweep_id,
        files,
        addresses,
    })
}

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if kind.is_symlink() {
            // A store link is copied as a link, dangling or not.
            #[cfg(unix)]
            std::os::unix::fs::symlink(fs::read_link(entry.path())?, &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Input layout: two bytes choose the file, one byte the damage, four
/// bytes an offset; the rest is the data written.
fn store_files(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    thread_local! {
        static BUILT: std::cell::RefCell<Option<BuiltStore>> =
            const { std::cell::RefCell::new(None) };
    }
    if bytes.len() < 7 {
        return Ok(());
    }
    BUILT.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            let home = ctx
                .dir
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(std::env::temp_dir)
                .join("store-base");
            *slot = Some(build_store(&home)?);
        }
        let built = slot.as_ref().expect("built");
        let root = ctx.dir.join("store");
        let _ = fs::remove_dir_all(&root);
        copy_tree(&built.pristine, &root)
            .map_err(|error| format!("copying {}: {error}", built.pristine.display()))?;
        let choice = usize::from(u16::from_le_bytes([bytes[0], bytes[1]])) % built.files.len();
        let path = root.join(&built.files[choice]);
        let offset = u32::from_le_bytes(bytes[3..7].try_into().unwrap()) as usize;
        let data = &bytes[7..];
        let mut contents = fs::read(&path).unwrap_or_default();
        match bytes[2] % 4 {
            0 => contents = data.to_vec(),
            1 => {
                let at = offset % (contents.len() + 1);
                let end = (at + data.len()).min(contents.len());
                contents[at..end].copy_from_slice(&data[..end - at]);
            }
            2 => contents.truncate(offset % (contents.len() + 1)),
            _ => {
                let at = offset % (contents.len() + 1);
                contents.splice(at..at, data.iter().copied());
            }
        }
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::remove_file(&path);
        fs::write(&path, &contents)
            .map_err(|error| format!("writing {}: {error}", path.display()))?;
        zword::batch_pack::clear_caches();
        read_store(&root, built)
    })
}

fn read_store(root: &Path, built: &BuiltStore) -> Result<(), String> {
    let (binary_id, sweep_id) = (&built.binary_id, &built.sweep_id);
    // A snapshot that is returned must still hash to its identity.
    if let Ok(path) = seen("open_snapshot", store::open_snapshot(root, binary_id))
        && let Ok(hash) = store::hash_file(&path)
        && hash != *binary_id
    {
        return Err(format!(
            "open_snapshot returned bytes hashing to {hash}, not {binary_id}"
        ));
    }
    let _ = seen(
        "sweep_progress",
        sweep::sweep_progress(root, binary_id, sweep_id),
    );
    let _ = seen(
        "read_sweep_page",
        sweep::read_sweep_page(root, binary_id, sweep_id, 0, 64),
    );
    let _ = sweep::read_sweep_ranges(root, binary_id, sweep_id, 0, 64);
    let _ = seen(
        "read_sweep_integrity",
        sweep::read_sweep_integrity(root, binary_id, sweep_id, sweep::SweepKind::Native, 0, 64),
    );
    for &address in &built.addresses {
        let _ = seen(
            "read_function_page",
            store::read_function_page(root, binary_id, address, 0, 4),
        );
        let _ = store::load_function_graph(root, binary_id, address, None, 100_000, 10_000);
    }
    let _ = store::stored_packs(root, binary_id, 64);
    let _ = symbols::page(
        root,
        binary_id,
        &symbols::SymbolQuery {
            view: symbols::SymbolView::All,
            name_contains: None,
            ignore_case: false,
        },
        0,
        32,
    );
    let imported = Imported {
        root: root.to_path_buf(),
        binary_id: binary_id.clone(),
    };
    with_session(&imported, |session| {
        let _ = seen_json(
            "onecall::list_functions",
            onecall::list_functions(
                session,
                &onecall::FunctionListing {
                    offset: 0,
                    limit: 16,
                    named_only: false,
                    from: None,
                },
            ),
        );
        let options = onecall::DecompileOptions {
            max_bytes: 8_192,
            ..Default::default()
        };
        let _ = seen_json(
            "onecall::decompile",
            onecall::decompile(session, &onecall::Subject::Name("main".into()), options),
        );
        if let Some(&address) = built.addresses.first() {
            let subject = onecall::Subject::Address(address);
            let _ = onecall::xrefs(session, &subject, 0, 16);
            let _ = onecall::function_at(session, address);
        }
        let _ = onecall::find_string(
            session,
            &onecall::StringSearch {
                text: "e".into(),
                ignore_case: true,
                exact: false,
            },
            0,
            8,
            32,
        );
    });
    Ok(())
}

fn leb(_: &Ctx, bytes: &[u8]) -> Result<(), String> {
    let mut at = 0;
    let mut values = 0;
    while at < bytes.len() && values < 4096 {
        match zword::dyld_macho::read_uleb(&bytes[at..]) {
            Some((_, used)) if used > 0 => {
                if used > bytes.len() - at {
                    return Err(format!(
                        "read_uleb used {used} bytes of {}",
                        bytes.len() - at
                    ));
                }
                at += used;
            }
            _ => at += 1,
        }
        values += 1;
    }
    let dylibs = vec![
        "/usr/lib/libSystem.B.dylib".to_owned(),
        "libfoo.dylib".to_owned(),
    ];
    let walk = zword::dyld_symbols::walk_export_trie(bytes, 0x1_0000_0000, &dylibs, 4096);
    let _ = walk;
    let _ = macho_fixups::decode_bytes(bytes);
    let _ = zword::decompile::callees::x86_stub_entries(0x1000, bytes);
    let _ = zword::decompile::callees::aarch64_stub_entries(0x1000, bytes);
    Ok(())
}

fn types_debug_elf(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    let Some(imported) = import(ctx, bytes) else {
        return Ok(());
    };
    with_session(&imported, |session| {
        let _ = seen_json(
            "types::debug::load_debug_info",
            types::debug::load_debug_info(
                session,
                &types::debug::Load {
                    path: None,
                    force: true,
                    replace: true,
                    dry_run: false,
                },
                &writer(),
            ),
        );
        let _ = seen_json(
            "onecall::decompile",
            onecall::decompile(
                session,
                &onecall::Subject::Name("main".into()),
                onecall::DecompileOptions {
                    max_bytes: 8_192,
                    ..Default::default()
                },
            ),
        );
    });
    Ok(())
}

fn lzfse(_: &Ctx, bytes: &[u8]) -> Result<(), String> {
    const LIMIT: u64 = 4 << 20;
    let Some((&selector, payload)) = bytes.split_first() else {
        return Ok(());
    };
    // decmpfs inline attribute: magic, type, declared size, payload.
    let size = (u64::from(selector) + 1) * 4096;
    for compression_type in [7u32, 11, 13] {
        let mut attribute = b"fpmc".to_vec();
        attribute.extend(compression_type.to_le_bytes());
        attribute.extend(size.to_le_bytes());
        attribute.extend_from_slice(payload);
        if let Ok(header) = zword::decmpfs::parse_header(&attribute) {
            let _ = zword::decmpfs::decode(&header, &attribute, None, LIMIT, &mut Sink(0));
        }
    }
    let _ = zword::img4_decode::decode_plaintext(payload, None, None, LIMIT, &mut Sink(0));
    let _ = zword::img4_decode::decode_plaintext(payload, Some(1), Some(size), LIMIT, &mut Sink(0));
    Ok(())
}

fn arm_decode(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    let Some((&selector, code)) = bytes.split_first() else {
        return Ok(());
    };
    let code = &code[..code.len().min(8 * 1024)];
    if code.is_empty() {
        return Ok(());
    }
    // 0: AArch64, 1: ARM, 2: big-endian ARM.
    let (wide, big, machine) = match selector % 3 {
        0 => (true, false, 183),
        1 => (false, false, 40),
        _ => (false, true, 40),
    };
    let elf = crate::common::corpus::elf_sectionless(wide, big, machine, code);
    let path = ctx.file("code.elf", &elf);
    let Ok(image) = Image::open(&path) else {
        return Ok(());
    };
    for segment in image.info.segments.iter().take(2) {
        let step = if wide { 4 } else { 2 };
        let mut offset = 0u64;
        while offset < code.len() as u64 && offset < 2048 * step {
            // An odd address asks for Thumb on ARM.
            let thumb = u64::from(!wide && selector & 4 != 0);
            let _ =
                instruction_window::instructions_at(&image, segment.address + offset + thumb, 1);
            offset += step;
        }
        let _ = instruction_window::instructions_at(&image, segment.address, 256);
    }
    Ok(())
}

fn xml_plist(_: &Ctx, bytes: &[u8]) -> Result<(), String> {
    let _ = zword::build_manifest_plist::is_binary_plist(bytes);
    let _ = zword::build_manifest_plist::parse(bytes);
    let _ = zword::xnu_plist::parse(bytes);
    Ok(())
}

fn source_rust(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    let tree = ctx.dir.join("tree");
    fs::create_dir_all(tree.join("src")).map_err(|error| error.to_string())?;
    fs::write(
        tree.join("Cargo.toml"),
        "[package]\nname = \"fuzzed\"\nversion = \"0.0.0\"\n",
    )
    .map_err(|error| error.to_string())?;
    fs::write(tree.join("src/lib.rs"), bytes).map_err(|error| error.to_string())?;
    let root = ctx.store();
    let Ok(snapshot) = seen(
        "import_directory",
        zword::source_index::import_directory(&root, &tree),
    ) else {
        return Ok(());
    };
    for edition in [
        zword::source_symbols::RustEdition::E2015,
        zword::source_symbols::RustEdition::E2021,
    ] {
        if let Ok(index) = seen(
            "source_symbols::build",
            zword::source_symbols::build(&root, &snapshot.snapshot_id, edition),
        ) {
            for name in ["main", "new", "a"] {
                let _ = zword::source_symbols::page(
                    &root,
                    &snapshot.snapshot_id,
                    &index.index_id,
                    name,
                    None,
                    0,
                    16,
                );
            }
        }
    }
    Ok(())
}

fn zip_member(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    let path = ctx.file("input.zip", bytes);
    let _ = artifact::inspect_page(&path, 0, 16);
    let _ = artifact::archive_members_containing(&path, "a", 0, 16);
    let _ = artifact::apk_dex_members(&path, 0, 16);
    let out = ctx.dir.join("out");
    let _ = fs::create_dir_all(&out);
    for index in 0..3 {
        let _ = artifact::materialize_entry(&path, index, &out, 4 << 20);
    }
    Ok(())
}

struct Sink(u64);
impl std::io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len() as u64;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn firmware(ctx: &Ctx, bytes: &[u8]) -> Result<(), String> {
    use zword::*;
    let len = bytes.len() as u64;
    const LIMIT: usize = 4 << 20;
    let _ = devicetree::looks_like_devicetree(bytes);
    let _ = devicetree::nodes(bytes, 0, 32);
    let _ = devicetree::node(bytes, "/", 0, 32);
    let _ = devicetree::node(bytes, "/chosen", 0, 32);
    let _ = im4m::decode(bytes);
    let _ = trustcache::looks_like_trustcache(bytes);
    let _ = trustcache::page(bytes, 0, 32);
    let _ = xnu_plist::parse(bytes);
    let _ = rtkit::inspect_bytes(bytes, None, None);
    let _ = rtkit::ftab_segments(bytes);
    let _ = sep::looks_like_sep_firmware(bytes);
    let _ = sep::inspect(bytes);
    let _ = iboot::identify_banner(bytes);
    let _ = iboot::inspect(bytes, None, None);
    let _ = raw_firmware::payload_kind(bytes);
    let options = raw_firmware::InspectOptions {
        base: None,
        arch: None,
        iv_key: None,
        offset: 0,
        limit: 32,
    };
    let _ = raw_firmware::inspect(bytes.to_vec(), &options);
    let _ = raw_firmware::iboot_symbol_page(
        bytes.to_vec(),
        raw_firmware::SymbolKind::Functions,
        &options,
    );
    let mut out = Vec::new();
    let _ = lzvn::decode(bytes, &mut out, None, LIMIT);
    out.clear();
    let _ = lzbitmap::decode(bytes, &mut out, LIMIT);
    out.clear();
    let _ = pbzx_xz::decode(bytes, &mut out, LIMIT);
    drop(out);
    let _ = pbzx::inspect(&mut Cursor::new(bytes), 0, 32);
    let _ = pbzx::decode(&mut Cursor::new(bytes), LIMIT as u64, &mut Sink(0));
    let _ = aea::inspect(&mut Cursor::new(bytes));
    let _ = aea_reader::read_header(&mut Cursor::new(bytes));
    let _ = aea_reader::parse_auth_data(bytes);
    let _ = apple_archive::list(Cursor::new(bytes), 0, 32, 16 << 20);
    for index in 0..2 {
        let _ = apple_archive::extract(Cursor::new(bytes), index, LIMIT as u64, 16 << 20, &mut Sink(0));
    }
    if let Ok(header) = decmpfs::parse_header(bytes) {
        let mut fork: &[u8] = bytes;
        let _ = decmpfs::decode(
            &header,
            bytes,
            Some(&mut fork as &mut dyn decmpfs::ForkSource),
            LIMIT as u64,
            &mut Sink(0),
        );
    }
    let _ = android_resources::parse(bytes);
    if let Ok(Some(layout)) = iso9660::detect(&mut Cursor::new(bytes), len) {
        let _ = iso9660::inspect(&mut Cursor::new(bytes), len, layout, 0, 32);
        for index in 0..3 {
            if let Ok(entry) = iso9660::locate(&mut Cursor::new(bytes), len, layout, index) {
                let _ =
                    iso9660::copy_entry(&mut Cursor::new(bytes), len, layout, &entry, &mut Sink(0));
            }
        }
    }
    if let Ok(Some(layout)) = xdvdfs::detect(&mut Cursor::new(bytes), len) {
        let _ = xdvdfs::inspect(&mut Cursor::new(bytes), len, layout, 0, 32);
        for index in 0..3 {
            if let Ok(entry) = xdvdfs::locate(&mut Cursor::new(bytes), len, layout, index) {
                let _ =
                    xdvdfs::copy_entry(&mut Cursor::new(bytes), len, layout, &entry, &mut Sink(0));
            }
        }
    }
    let _ = xbe::parse(&mut Cursor::new(bytes), len);
    let _ = playstation_pkg::inspect(&mut Cursor::new(bytes), len, 0, 32);
    let _ = orbis_pkg::inspect(&mut Cursor::new(bytes), len, 0, 32);
    let _ = playstation_sfo::inspect(&mut Cursor::new(bytes), len, 0, 32);
    if let Ok(tim) = ps_tim::inspect(&mut Cursor::new(bytes), 0, len) {
        let _ = ps_tim::decode_rgba8(&mut Cursor::new(bytes), &tim, None, LIMIT as u64);
    }
    if let Ok(vag) = ps_vag::inspect(&mut Cursor::new(bytes), 0, len) {
        let _ = ps_vag::decode_wav(&mut Cursor::new(bytes), &vag, &mut Sink(0), LIMIT as u64);
    }
    if let Ok(catalog) = xa_audio::inspect(&mut Cursor::new(bytes)) {
        let _ = serde_json::to_string(&catalog);
        if let Ok(plan) = xa_audio::plan(&mut Cursor::new(bytes), 1, 0) {
            let _ = xa_audio::decode_wav(&mut Cursor::new(bytes), &plan, &mut Sink(0));
        }
    }
    let _ = kernel_fixups::parse(bytes);
    if let Ok(starts) = thread_starts::parse_starts(bytes) {
        let _ = thread_starts::walk(&starts, 0x1000, |address| {
            let at = address.checked_sub(0x1000)? as usize;
            Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
        });
    }
    let _ = cryptex::identify_head(&bytes[..bytes.len().min(4096)]);
    // File-path entry points of the same formats, and the kernelcache
    // readers behind `zword kernel`.
    let path = ctx.file("input.bin", bytes);
    let _ = artifact::kind(&path);
    let _ = artifact::inspect_page(&path, 0, 16);
    let _ = rtkit::inspect_path(&path);
    let _ = cryptex::identify(&path, 0, 16);
    let _ = cryptex::components(&path, 0, 16, true);
    let _ = artifact::inspect_xa_audio(&path);
    let _ = kernelcache::probe(&path);
    if kernel_query::looks_like_kernelcache(&path) {
        let root = ctx.store();
        for view in [
            kernel_query::View::Summary,
            kernel_query::View::Kexts,
            kernel_query::View::Syscalls,
            kernel_query::View::Classes,
            kernel_query::View::Names,
        ] {
            let _ = kernel_query::query(
                &root,
                &path,
                view,
                &kernel_query::QueryOptions {
                    limit: Some(16),
                    ..Default::default()
                },
            );
        }
    }
    Ok(())
}
