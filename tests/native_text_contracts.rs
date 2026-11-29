#![cfg(not(feature = "python"))]

#[test]
fn repeat_cond_text_shared() {
    use tpdecomp_rs::s1a::repeat_exit_text;

    for (kind, width, value, jcc, expected) in [
        (Some("word"), 2, 5, "jne", Some("G <> 5")),
        (Some("word"), 2, 5, "je", Some("G = 5")),
        (Some("integer"), 1, 0xfe, "jne", Some("G <> -2")),
        (Some("integer"), 2, 0x8000, "jne", Some("G <> -32768")),
        (Some("word"), 1, 0x80, "jne", None),
        (None, 2, 5, "jne", None),
        (Some("byte"), 2, 5, "jne", Some("G <> 5")),
        (Some("byte"), 1, 5, "jne", Some("G <> 5")),
        (Some("word"), 1, 10, "ja", Some("G > 10")),
        (Some("word"), 1, 10, "jbe", Some("G <= 10")),
        (Some("integer"), 1, 10, "jg", Some("G > 10")),
        (Some("integer"), 1, 10, "jle", Some("G <= 10")),
        (Some("word"), 1, 10, "jg", None),
        (Some("integer"), 1, 10, "ja", None),
        (Some("word"), 1, 10, "jo", None),
        (Some("byte"), 0, 5, "ja", Some("G > 5")),
    ] {
        let variables = kind.map(|kind| (0, ("G".into(), kind.into()))).into_iter().collect();
        let row = ("mem".into(), 0, value, width, jcc.into(), 0, 0, 0);
        assert_eq!(repeat_exit_text(row, &variables, "").as_deref(), expected, "{kind:?}/{width}/{jcc}");
    }
}

#[test]
fn code_ratio_counts_blocks() {
    use tpdecomp_rs::reindent::code_ratio;

    let text = concat!(
        "unit U;\ninterface\nconst C = 1;\nimplementation\nvar G: Integer;\n",
        "procedure P; far;\nbegin\n  G := 1; { trailing }\n  G := Ord('{'); (* trailing *)\n",
        "  asm\n    mov ax, bx { trailing }\n    { note }\n    (* note *)\n  end;\n",
        "  asm mov cx, dx end;\nend;\nend.",
    );
    assert_eq!(code_ratio(text), (11, 4));
    let commented = format!("{{ header }}\n{}\n{{ footer }}",
        text.replace("  asm\n", "  { extra }\n  (* extra *)\n  asm\n"));
    assert_eq!(code_ratio(&commented), (11, 4));
    assert_eq!(code_ratio(&text.replace("{ trailing }", "{ changed comment }")), (11, 4));
}

#[test]
fn stock_markers_grade_partial_vs_pinned() {
    use tpdecomp_rs::ledger::{stock_evidence_units, unit_stock_marker};

    let crt = concat!(
        "unit TPD1B4C;\n{ stock init match: Crt (7.0, 7.01) }\n",
        "interface\nprocedure TPDR1B4C;\nprocedure P000D; far;\n",
        "{$L TPD1B4C.OBJ}\nimplementation\nprocedure P000D; external;\nend.\n",
    );
    assert_eq!(stock_evidence_units(crt), ["Crt"]);
    assert_eq!(unit_stock_marker(crt), "[PAS+OBJ ?? Crt equiv]");

    let dos = concat!(
        "unit TPD1B44;\n{ stock code match: Dos (5.5, 7.0, 7.01) }\n",
        "interface\nprocedure TPDR1B44;\nprocedure GetTime(var A: Word); far;\n",
        "{$L TPD1B44.OBJ}\nimplementation\nprocedure GetTime(var A: Word); external;\nend.\n",
    );
    assert_eq!(stock_evidence_units(dos), ["Dos"]);
    assert_eq!(unit_stock_marker(dos), "[PAS+OBJ !! Dos equiv]");

    let system = concat!(
        "unit TPD1C71;\n{ System unit segment: binary object kept for linking, never decoded }\n",
        "interface\nprocedure TPDR1C71;\n{$L TPD1C71.OBJ}\n",
        "implementation\nprocedure TPDR1C71; external;\nend.\n",
    );
    assert!(stock_evidence_units(system).is_empty());
    assert_eq!(unit_stock_marker(system), "[PAS+OBJ !! System equiv]");

    let plain = concat!(
        "unit TPD0CFB;\ninterface\nprocedure TPDR0CFB;\nprocedure P0004; far;\n",
        "{$L TPD0CFB.OBJ}\nimplementation\nprocedure P0004; external;\nend.\n",
    );
    assert_eq!(unit_stock_marker(plain), "[PAS+OBJ]");

    let multi = concat!(
        "unit X;\n{ stock code match: Crt (7.0), Dos (7.0) }\n",
        "interface\nprocedure TPDR0001;\nprocedure P0002; far;\n",
        "{$L X.OBJ}\nimplementation\nend.\n",
    );
    assert_eq!(stock_evidence_units(multi), ["Crt", "Dos"]);
    assert_eq!(unit_stock_marker(multi), "[PAS+OBJ ?? Crt/Dos equiv]");

    let patched = concat!(
        "unit Crt1;\n{ patch Crt.1 }\n{ original paragraph 1B4Ch }\n",
        "interface\nprocedure TPDR1B4C;\nprocedure ClrScr; far;\n",
        "{$L Crt1.OBJ}\nimplementation\nprocedure ClrScr; external;\n",
        "begin\n  P000D;\nend.\n",
    );
    assert_eq!(unit_stock_marker(patched), "[PAS+OBJ == Crt.1 patch]");
}

#[test]
fn sig_parser_declines_unknown_shapes() {
    use tpdecomp_rs::tpu_layout::{read_integer_constant, read_proc_signature};

    let good = b"\x09\x00\x20\x00\x00\x00\x00\x00\x00\x00\x06\x0d\x04\x00\x00\x00\
        \x00\x00\x00\x00\x00\x00\x01\x00\x2a\x01\xfc\x00\x02\x00\x00";
    let read = |bytes: &[u8], debug| read_proc_signature(bytes, 0, 1, debug, None, None, None).unwrap();
    assert_eq!(read(good, false).unwrap().params[0].kind, "Integer");
    for (index, invalid) in [(24, 0xff), (28, 0x09), (26, 0xfe)] {
        let mut bad = *good;
        bad[index] = invalid;
        assert!(read(&bad, false).is_none());
    }
    assert!(read(good, true).is_none());
    assert!(read(&good[..20], false).is_none());

    for (bytes, expected) in [
        (b"\x52\x01\xfc\x00\x06\x00\x00\x00".as_slice(), Some(6)),
        (b"\x52\x01\xfc\x00\xff\xff\xff\xff", Some(-1)),
        (b"\x53\x01\xfc\x00\x06\x00\x00\x00", None),
        (b"\x52\x01\xfc", None),
    ] {
        assert_eq!(read_integer_constant(bytes, 0, None).unwrap(), expected);
    }
}
