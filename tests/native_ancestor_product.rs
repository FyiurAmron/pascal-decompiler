//! TPC 7.0 G+ register allocation for a product stored two static links up.
#![cfg(not(feature = "python"))]

const SOURCE: &str = r#"program Product;
{$G+,S-}
type
  Input = record pad: array[1..752] of Byte; value: Word end;
  Cell = record pad: array[1..6] of Byte; x, y: Word end;
var data: Input;
procedure Owner;
var grid: array[0..2, 0..19] of Cell;
  procedure Middle(var src: Input; unused: LongInt; row: Byte);
    procedure Store;
    var i, j, k: ShortInt;
    begin
      grid[row, i].x := src.value * 20;
      grid[row, k * 4 + j + 2].x := src.value * 20
    end;
  begin Store end;
begin Middle(data, 0, 0) end;
begin Owner end.
"#;

#[test]
#[ignore = "requires installed TPC 7.0"]
fn product_survives_two_index_scales_and_two_frame_links() {
    use std::path::Path;
    use tpdecomp_rs::emu::{compile_make, compiler_units_at, verified_compiler_at, CompilerBuild};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = verified_compiler_at(root, "7.0").unwrap();
    let units = compiler_units_at(&compiler);
    let work_root = root.join("build/tmp");
    std::fs::create_dir_all(&work_root).unwrap();
    let sources = [("PRODUCT".into(), SOURCE.into())].into_iter().collect();
    let build = CompilerBuild {
        compiler: &compiler, units: units.as_deref(), work_root: &work_root,
        sources: &sources, timeout: Some(30), objects: None, mtimes: &Default::default(),
    };
    let output = compile_make(&build, "PRODUCT").unwrap();
    // TPD0176.PAS:6369-6385 and 10753-10776. TPC evaluates the right
    // operand of the sum first: j + k * 4 would save the shift in DX.
    let product: &[u8] = &[
        0x8b, 0x7e, 4, 0x36, 0xc4, 0x7d, 12, 0x26, 0x6b, 0x85, 0xf0, 2, 20, 0x8b, 0xc8,
    ];
    let simple = &[0x8a, 0x46, 0xff, 0x98];
    let composite = &[
        0x8a, 0x46, 0xfe, 0x98, 0x8b, 0xd0, 0x8a, 0x46, 0xfd, 0x98,
        0xc1, 0xe0, 2, 0x03, 0xc2, 0x40, 0x40,
    ];
    let store = &[
        0x6b, 0xc0, 10, 0x8b, 0xd0, 0x8b, 0x7e, 4, 0x36, 0x8a, 0x45, 6, 0x30, 0xe4,
        0x69, 0xc0, 200, 0, 0x8b, 0x7e, 4, 0x36, 0x8b, 0x7d, 4, 0x03, 0xf8, 0x03, 0xfa,
        0x36, 0x89, 0x8d, 0xae, 0xfd,
    ];
    let expected = [product, simple, store, product, composite, store].concat();
    assert!(output["PRODUCT.EXE"].windows(expected.len()).any(|bytes| bytes == expected));
}
