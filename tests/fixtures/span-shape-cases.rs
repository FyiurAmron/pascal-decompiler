// Fixed _span_shapes calls from tests/test_common.py, in invocation order.
// Each replay pins the returned shapes (including None) and context sinks.

#[test]
fn str_num_renders_conversion_call() {
    let engine = replay(0, r#"
512	8a86fffd	mov	al, byte ptr [bp - 0x201]	false	-	-	460
516	30e4	xor	ah, ah	false	-	-	1503
518	31d2	xor	dx, dx	false	-	-	1503
520	52	push	dx	false	-	-	609
521	50	push	ax	false	-	-	609
522	31c0	xor	ax, ax	false	-	-	1503
524	50	push	ax	false	-	-	609
525	8dbef2fb	lea	di, [bp - 0x40e]	false	-	-	332
529	16	push	ss	false	-	-	609
530	57	push	di	false	-	-	609
531	b8ff00	mov	ax, 0xff	false	-	-	460
534	50	push	ax	false	-	-	609
535	9a840aae1b	lcall	x	true	-	7086:2692	170
"#,
        SpanCtx {
            helpers: [(2692, HelperMirror { name: "str_of_long".into(), pops: 12, framed: true, note: "".into() })].into(),
            spans: vec![512],
            paragraph: -1,
            body_start: 512,
            body_end: 540,
            frame_locals: [(513, ("L201".into(), "byte".into())), (1038, ("L40E".into(), "string".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(512,(540,[s18:  Str(L201, L40E);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    assert_flat_emission(&engine, &["  Str(L201, L40E);"], 28);
}

#[test]
fn readln_local_renders_frame_dest() {
    let engine = replay(0, r#"
768	bf0200	mov	di, 2	false	-	-	460
771	1e	push	ds	false	-	-	609
772	57	push	di	false	-	-	609
773	8dbefdfd	lea	di, [bp - 0x203]	false	-	-	332
777	16	push	ss	false	-	-	609
778	57	push	di	false	-	-	609
779	b8ff00	mov	ax, 0xff	false	-	-	460
782	50	push	ax	false	-	-	609
783	9a35060500	lcall	x	true	-	5:1589	170
788	9a9d050500	lcall	x	true	-	5:1437	170
793	9a91020500	lcall	x	true	-	5:657	170
"#,
        SpanCtx {
            helpers: [(1589, HelperMirror { name: "text_read_str".into(), pops: 10, framed: false, note: "".into() }), (1437, HelperMirror { name: "text_readln".into(), pops: 6, framed: false, note: "".into() }), (657, HelperMirror { name: "io_check".into(), pops: 0, framed: false, note: "".into() })].into(),
            variables: [(2, ("F".into(), "text".into()))].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 798,
            frame_locals: [(515, ("L203".into(), "string".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(798,[s18:  ReadLn(F, L203);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    assert_flat_emission(&engine, &["  ReadLn(F, L203);"], 30);
}

#[test]
fn readln_frame_array_renders_element() {
    let engine = replay(0, r#"
768	bf0200	mov	di, 2	false	-	-	460
771	1e	push	ds	false	-	-	609
772	57	push	di	false	-	-	609
773	8a46fe	mov	al, byte ptr [bp - 2]	false	-	-	460
776	30e4	xor	ah, ah	false	-	-	1503
778	ba5100	mov	dx, 0x51	false	-	-	460
781	f7e2	mul	dx	false	-	-	498
783	8bf8	mov	di, ax	false	-	-	460
785	8dbb51f9	lea	di, [bp + di - 0x6af]	false	-	-	332
789	16	push	ss	false	-	-	609
790	57	push	di	false	-	-	609
791	b85000	mov	ax, 0x50	false	-	-	460
794	50	push	ax	false	-	-	609
795	9a2909ae1b	lcall	x	true	-	7086:2345	170
800	9a0008ae1b	lcall	x	true	-	7086:2048	170
805	9af404ae1b	lcall	x	true	-	7086:1268	170
"#,
        SpanCtx {
            helpers: [(2345, HelperMirror { name: "text_read_str".into(), pops: 10, framed: false, note: "".into() }), (2048, HelperMirror { name: "text_readln".into(), pops: 6, framed: false, note: "".into() }), (1268, HelperMirror { name: "io_check".into(), pops: 0, framed: false, note: "".into() })].into(),
            variables: [(2, ("F".into(), "text".into()))].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 810,
            frame_locals: [(1630, ("L65E".into(), "array:1711:81:1".into())), (2, ("L2".into(), "byte".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(810,[s22:  ReadLn(F, L65E[L2]);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    assert_flat_emission(&engine, &["  ReadLn(F, L65E[L2]);"], 42);
    replay(1, r#"
768	bf0200	mov	di, 2	false	-	-	460
771	1e	push	ds	false	-	-	609
772	57	push	di	false	-	-	609
773	8a46fe	mov	al, byte ptr [bp - 2]	false	-	-	460
776	30e4	xor	ah, ah	false	-	-	1503
778	ba5100	mov	dx, 0x51	false	-	-	460
781	f7e2	mul	dx	false	-	-	498
783	8bf8	mov	di, ax	false	-	-	460
785	8dbb51f9	lea	di, [bp + di - 0x6af]	false	-	-	332
789	16	push	ss	false	-	-	609
790	57	push	di	false	-	-	609
791	b85000	mov	ax, 0x50	false	-	-	460
791	b85100	mov	ax, 0x51	false	-	-	460
795	9a2909ae1b	lcall	x	true	-	7086:2345	170
800	9a0008ae1b	lcall	x	true	-	7086:2048	170
805	9af404ae1b	lcall	x	true	-	7086:1268	170
"#,
        SpanCtx {
            helpers: [(2345, HelperMirror { name: "text_read_str".into(), pops: 10, framed: false, note: "".into() }), (2048, HelperMirror { name: "text_readln".into(), pops: 6, framed: false, note: "".into() }), (1268, HelperMirror { name: "io_check".into(), pops: 0, framed: false, note: "".into() })].into(),
            variables: [(2, ("F".into(), "text".into()))].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 810,
            frame_locals: [(1630, ("L65E".into(), "array:1711:81:1".into())), (2, ("L2".into(), "byte".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            span_set_memo: Some([768].into()),
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn assign_names_file_and_literal() {
    let engine = replay(0, r#"
768	bf0200	mov	di, 2	false	-	-	460
771	1e	push	ds	false	-	-	609
772	57	push	di	false	-	-	609
773	bf4200	mov	di, 0x42	false	-	-	460
776	0e	push	cs	false	-	-	609
777	57	push	di	false	-	-	609
778	9a4905ae1b	lcall	x	true	-	7086:1353	170
"#,
        SpanCtx {
            helpers: [(1353, HelperMirror { name: "file_assign".into(), pops: 8, framed: false, note: "".into() })].into(),
            variables: [(2, ("F".into(), "text".into()))].into(),
            record_text: [(66, b"\x74\x6e\x2e\x64\x61\x74".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 785,
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(783,[s22:  Assign(F, 'tn.dat');]))],[],[],[],[],[],[],[],[],[],[66],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    assert_flat_emission(&engine, &["  Assign(F, 'tn.dat');"], 15);
}

#[test]
fn str_repeat_closes_loop() {
    replay(0, r#"
768	50	push	ax	false	-	-	609
769	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
773	16	push	ss	false	-	-	609
774	57	push	di	false	-	-	609
775	bf4200	mov	di, 0x42	false	-	-	460
778	0e	push	cs	false	-	-	609
779	57	push	di	false	-	-	609
780	9a5b0bae1b	lcall	x	true	-	7086:2907	170
785	75ed	jne	0x300	false	768	-	265
"#,
        SpanCtx {
            helpers: [(2907, HelperMirror { name: "str_eq".into(), pops: 8, framed: false, note: "".into() })].into(),
            record_text: [(66, b"\x40".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 787,
            frame_locals: [(512, ("L200".into(), "string".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[(769,(768,787,s19:  until L200 = '@';))],[],[],[],[],[],[66],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn assign_local_renders_frame_text() {
    let engine = replay(0, r#"
768	8dbefefe	lea	di, [bp - 0x102]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf4200	mov	di, 0x42	false	-	-	460
777	0e	push	cs	false	-	-	609
778	57	push	di	false	-	-	609
779	9a4905ae1b	lcall	x	true	-	7086:1353	170
"#,
        SpanCtx {
            helpers: [(1353, HelperMirror { name: "file_assign".into(), pops: 8, framed: false, note: "".into() })].into(),
            record_text: [(66, b"\x62\x6f\x6f\x6b\x2e\x64\x61\x74".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 784,
            frame_locals: [(258, ("LF".into(), "text".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(784,[s25:  Assign(LF, 'book.dat');]))],[],[],[],[],[],[],[],[],[],[66],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    assert_flat_emission(&engine, &["  Assign(LF, 'book.dat');"], 16);
}

#[test]
fn sized_reset_renders_frame_file() {
    let engine = replay(0, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	6a01	push	push 1	false	-	-	609
776	9a150a341a	lcall	x	true	-	6708:2581	170
"#,
        SpanCtx {
            helpers: [(2581, HelperMirror { name: "file_open_reset_untyped".into(), pops: 6, framed: true, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 784,
            frame_locals: [(128, ("L128".into(), "file".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(781,[s7:  {$I-},s17:  Reset(L128, 1);,s7:  {$I+}]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[true],true)",
    );
    assert_flat_emission(&engine, &["  {$I-}", "  Reset(L128, 1);", "  {$I+}"], 13);
}

#[test]
fn sized_reset_renders_bare_under_pure_header() {
    let engine = replay(0, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	6a01	push	push 1	false	-	-	609
776	9a150a341a	lcall	x	true	-	6708:2581	170
"#,
        SpanCtx {
            helpers: [(2581, HelperMirror { name: "file_open_reset_untyped".into(), pops: 6, framed: true, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 784,
            frame_locals: [(128, ("L128".into(), "file".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: true,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(781,[s17:  Reset(L128, 1);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[true],true)",
    );
    assert_flat_emission(&engine, &["  Reset(L128, 1);"], 13);
}

#[test]
fn untyped_close_renders_frame_file() {
    replay(0, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	9a960a341a	lcall	x	true	-	6708:2710	170
"#,
        SpanCtx {
            helpers: [(2710, HelperMirror { name: "file_close_untyped".into(), pops: 4, framed: true, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 784,
            frame_locals: [(128, ("L128".into(), "file".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(779,[s7:  {$I-},s14:  Close(L128);,s7:  {$I+}]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[true],true)",
    );
    replay(1, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	9abe03711c	lcall	x	true	-	7281:958	170
779	9a9102711c	lcall	x	true	-	7281:657	170
"#,
        SpanCtx {
            helpers: [(958, HelperMirror { name: "file_close".into(), pops: 4, framed: true, note: "".into() }), (657, HelperMirror { name: "io_check".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 786,
            frame_locals: [(128, ("L128".into(), "text".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(784,[s14:  Close(L128);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn untyped_assign_renders_frame_file() {
    replay(0, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf4200	mov	di, 0x42	false	-	-	460
777	0e	push	cs	false	-	-	609
778	57	push	di	false	-	-	609
779	9ada09341a	lcall	x	true	-	6708:2522	170
"#,
        SpanCtx {
            helpers: [(2522, HelperMirror { name: "file_assign_untyped".into(), pops: 8, framed: false, note: "".into() })].into(),
            record_text: [(66, b"\x78\x2e\x64\x61\x74".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 784,
            frame_locals: [(128, ("L128".into(), "file".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(784,[s24:  Assign(L128, 'x.dat');]))],[],[],[],[],[],[],[],[],[],[66],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf4200	mov	di, 0x42	false	-	-	460
777	0e	push	cs	false	-	-	609
778	57	push	di	false	-	-	609
779	9ae602ae1b	lcall	x	true	-	7086:742	170
"#,
        SpanCtx {
            helpers: [(742, HelperMirror { name: "file_assign".into(), pops: 8, framed: false, note: "".into() })].into(),
            record_text: [(66, b"\x78\x2e\x64\x61\x74".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 784,
            frame_locals: [(128, ("L128".into(), "text".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(784,[s24:  Assign(L128, 'x.dat');]))],[],[],[],[],[],[],[],[],[],[66],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn seek_const_renders_frame_file() {
    replay(0, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	6a00	push	push 0	false	-	-	609
776	6a03	push	push 3	false	-	-	609
778	9a680b341a	lcall	x	true	-	6708:2920	170
"#,
        SpanCtx {
            helpers: [(2920, HelperMirror { name: "file_seek".into(), pops: 8, framed: true, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 784,
            frame_locals: [(128, ("L128".into(), "file".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(783,[s7:  {$I-},s16:  Seek(L128, 3);,s7:  {$I+}]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[true],true)",
    );
    replay(1, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	6a00	push	push 0	false	-	-	609
776	6a03	push	push 3	false	-	-	609
778	9a680b341a	lcall	x	true	-	6708:2920	170
"#,
        SpanCtx {
            helpers: [(2920, HelperMirror { name: "file_seek".into(), pops: 8, framed: true, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 784,
            frame_locals: [(128, ("L128".into(), "text".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "null",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn blockrw_renders_frame_buf() {
    replay(0, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	8dbe78fc	lea	di, [bp - 0x388]	false	-	-	332
778	16	push	ss	false	-	-	609
779	57	push	di	false	-	-	609
780	680003	push	push 0x300	false	-	-	609
783	31c0	xor	xor ax, ax	false	-	-	1503
785	50	push	push ax	false	-	-	609
786	50	push	push ax	false	-	-	609
787	9a000b341a	lcall	x	true	-	6708:2816	170
"#,
        SpanCtx {
            helpers: [(2816, HelperMirror { name: "file_block_read".into(), pops: 14, framed: false, note: "".into() }), (2823, HelperMirror { name: "file_block_write".into(), pops: 14, framed: false, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 800,
            frame_locals: [(128, ("L128".into(), "file".into())), (904, ("L904".into(), "buf".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(792,[s7:  {$I-},s29:  BlockRead(L128, L904, 768);,s7:  {$I+}]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[true],true)",
    );
    replay(1, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bfda04	mov	di, 0x4da	false	-	-	460
777	1e	push	ds	false	-	-	609
778	57	push	di	false	-	-	609
780	680003	push	push 0x300	false	-	-	609
783	31c0	xor	xor ax, ax	false	-	-	1503
785	50	push	push ax	false	-	-	609
786	50	push	push ax	false	-	-	609
787	9a070b341a	lcall	x	true	-	6708:2823	170
"#,
        SpanCtx {
            helpers: [(2816, HelperMirror { name: "file_block_read".into(), pops: 14, framed: false, note: "".into() }), (2823, HelperMirror { name: "file_block_write".into(), pops: 14, framed: false, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 800,
            arrays: [(1242, ("B04DA".into(), 25600))].into(),
            frame_locals: [(128, ("L128".into(), "file".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(792,[s7:  {$I-},s31:  BlockWrite(L128, B04DA, 768);,s7:  {$I+}]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[true],true)",
    );
    replay(2, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	c4be7cff	les	di, [bp - 0x84]	false	-	-	334
778	06	push	es	false	-	-	609
779	57	push	di	false	-	-	609
780	6a64	push	push 100	false	-	-	609
782	8d7efe	lea	di, [bp - 2]	false	-	-	332
785	16	push	ss	false	-	-	609
786	57	push	di	false	-	-	609
787	9a000b341a	lcall	x	true	-	6708:2816	170
"#,
        SpanCtx {
            helpers: [(2816, HelperMirror { name: "file_block_read".into(), pops: 14, framed: false, note: "".into() }), (2823, HelperMirror { name: "file_block_write".into(), pops: 14, framed: false, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 800,
            frame_locals: [(128, ("L128".into(), "file".into())), (132, ("L132".into(), "pointer".into())), (2, ("L2".into(), "word".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(792,[s7:  {$I-},s34:  BlockRead(L128, L132^, 100, L2);,s7:  {$I+}]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[true],true)",
    );
    replay(3, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	c43e0ac6	les	di, [0xc60a]	false	-	-	334
778	06	push	es	false	-	-	609
779	57	push	di	false	-	-	609
780	680003	push	push 0x300	false	-	-	609
783	31c0	xor	xor ax, ax	false	-	-	1503
785	50	push	push ax	false	-	-	609
786	50	push	push ax	false	-	-	609
787	9a000b341a	lcall	x	true	-	6708:2816	170
"#,
        SpanCtx {
            helpers: [(2816, HelperMirror { name: "file_block_read".into(), pops: 14, framed: false, note: "".into() }), (2823, HelperMirror { name: "file_block_write".into(), pops: 14, framed: false, note: "".into() })].into(),
            variables: [(50698, ("GC60A".into(), "pointer".into()))].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 800,
            frame_locals: [(128, ("L128".into(), "file".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(792,[s7:  {$I-},s31:  BlockRead(L128, GC60A^, 768);,s7:  {$I+}]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[true],true)",
    );
}

#[test]
fn blockrw_renders_abs_buf() {
    replay(0, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf0000	mov	di, 0	false	-	-	460
777	b800a0	mov	mov ax, 0xa000	false	-	-	460
780	50	push	push ax	false	-	-	609
781	57	push	di	false	-	-	609
782	6800fa	push	push 0xfa00	false	-	-	609
785	31c0	xor	xor ax, ax	false	-	-	1503
787	50	push	push ax	false	-	-	609
788	50	push	push ax	false	-	-	609
789	9a000b341a	lcall	x	true	-	6708:2816	170
"#,
        SpanCtx {
            helpers: [(2816, HelperMirror { name: "file_block_read".into(), pops: 14, framed: false, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 800,
            frame_locals: [(128, ("L128".into(), "file".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(794,[s7:  {$I-},s41:  BlockRead(L128, Ptr($A000, 0)^, 64000);,s7:  {$I+}]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[true],true)",
    );
    replay(1, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	b800a0	mov	mov ax, 0xa000	false	-	-	460
777	50	push	push ax	false	-	-	609
778	31ff	xor	xor di, di	false	-	-	1503
780	07	pop	pop es	false	-	-	585
781	06	push	push es	false	-	-	609
782	57	push	di	false	-	-	609
782	6800fa	push	push 0xfa00	false	-	-	609
785	31c0	xor	xor ax, ax	false	-	-	1503
787	50	push	push ax	false	-	-	609
788	50	push	push ax	false	-	-	609
789	9a000b341a	lcall	x	true	-	6708:2816	170
"#,
        SpanCtx {
            helpers: [(2816, HelperMirror { name: "file_block_read".into(), pops: 14, framed: false, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 800,
            frame_locals: [(128, ("L128".into(), "file".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(794,[s7:  {$I-},s39:  BlockRead(L128, Mem[$A000:0], 64000);,s7:  {$I+}]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[true],true)",
    );
    replay(2, r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf0000	mov	di, 0	false	-	-	460
777	b800a0	mov	mov ax, 0xa000	false	-	-	460
780	50	push	push ax	false	-	-	609
781	57	push	di	false	-	-	609
782	6800fa	push	push 0xfa00	false	-	-	609
785	31c0	xor	xor ax, ax	false	-	-	1503
787	50	push	push ax	false	-	-	609
788	50	push	push ax	false	-	-	609
789	9a000b341a	lcall	x	true	-	6708:2816	170
"#,
        SpanCtx {
            helpers: [(2816, HelperMirror { name: "file_block_read".into(), pops: 14, framed: false, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 800,
            frame_locals: [(128, ("L128".into(), "text".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "null",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn move_fillchar_render_buffers() {
    replay(0, r#"
768	c4be7cff	les	di, [bp - 0x84]	false	-	-	334
772	06	push	es	false	-	-	609
773	57	push	di	false	-	-	609
774	bf0000	mov	di, 0	false	-	-	460
777	b800a0	mov	mov ax, 0xa000	false	-	-	460
780	50	push	push ax	false	-	-	609
781	57	push	di	false	-	-	609
782	6800fa	push	push 0xfa00	false	-	-	609
785	9a801c341a	lcall	x	true	-	6708:7296	170
"#,
        SpanCtx {
            helpers: [(7296, HelperMirror { name: "move".into(), pops: 10, framed: false, note: "".into() }), (7332, HelperMirror { name: "fill_char".into(), pops: 8, framed: false, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 800,
            frame_locals: [(132, ("L132".into(), "pointer".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(790,[s37:  Move(L132^, Ptr($A000, 0)^, 64000);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
768	c43ebc03	les	di, [0x3bc]	false	-	-	334
772	06	push	es	false	-	-	609
773	57	push	di	false	-	-	609
774	68fc0f	push	push 0xffc	false	-	-	609
777	6a80	push	push -0x80	false	-	-	609
779	9aa41c341a	lcall	x	true	-	6708:7332	170
"#,
        SpanCtx {
            helpers: [(7296, HelperMirror { name: "move".into(), pops: 10, framed: false, note: "".into() }), (7332, HelperMirror { name: "fill_char".into(), pops: 8, framed: false, note: "".into() })].into(),
            variables: [(956, ("G03BC".into(), "pointer".into()))].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 800,
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(784,[s30:  FillChar(G03BC^, 4092, 128);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn ioresult_near_renders_own_call() {
    replay(0, r#"
768	9aed04341a	lcall	x	true	-	6708:1261	170
773	09c0	or	or ax, ax	false	-	-	512
775	7405	je	je 0x30e	false	782	-	260
777	6a01	push	push 1	false	-	-	609
779	e8f20f	call	0x400	false	1024	-	62
"#,
        SpanCtx {
            helpers: [(1261, HelperMirror { name: "ioresult".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![768, 1024],
            entries: [(3003, [(1024, "P0400".into())].into())].into(),
            paragraph: 3003,
            body_start: 768,
            body_end: 800,
            params: [(1024, vec![ParamSlotMirror { offset: 6, size: 2, is_var: false, typename: "Boolean".into(), capacity: None, is_link: false, is_result: false }])].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(782,[s36:  if IOResult <> 0 then P0400(True);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
768	9aed04341a	lcall	x	true	-	6708:1261	170
773	09c0	or	or ax, ax	false	-	-	512
775	7405	je	je 0x30e	false	782	-	260
777	6a01	push	push 1	false	-	-	609
779	e8f20f	call	0x400	false	1024	-	62
"#,
        SpanCtx {
            helpers: [(1261, HelperMirror { name: "ioresult".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![768, 1024],
            entries: [(3003, [(1024, "P0400".into())].into())].into(),
            paragraph: 3003,
            body_start: 768,
            body_end: 800,
            params: [(1024, vec![ParamSlotMirror { offset: 6, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }])].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(782,[s33:  if IOResult <> 0 then P0400(1);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(2, r#"
768	9aed04341a	lcall	x	true	-	6708:1261	170
773	09c0	or	or ax, ax	false	-	-	512
775	7405	je	je 0x30e	false	782	-	260
777	6800fc	push	push 0xfc00	false	-	-	609
780	e8f10f	call	0x400	false	1024	-	62
"#,
        SpanCtx {
            helpers: [(1261, HelperMirror { name: "ioresult".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![768, 1024],
            entries: [(3003, [(1024, "P0400".into())].into())].into(),
            paragraph: 3003,
            body_start: 768,
            body_end: 800,
            params: [(1024, vec![ParamSlotMirror { offset: 6, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }])].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(783,[s37:  if IOResult <> 0 then P0400(64512);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(3, r#"
768	9aed04341a	lcall	x	true	-	6708:1261	170
773	09c0	or	or ax, ax	false	-	-	512
775	7405	je	je 0x30e	false	782	-	260
777	6800fc	push	push 0xfc00	false	-	-	609
780	e8f10f	call	0x400	false	1024	-	62
"#,
        SpanCtx {
            helpers: [(1261, HelperMirror { name: "ioresult".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![768, 1024],
            entries: [(3003, [(1024, "P0400".into())].into())].into(),
            paragraph: 3003,
            body_start: 768,
            body_end: 800,
            params: [(1024, vec![ParamSlotMirror { offset: 6, size: 2, is_var: false, typename: "Boolean".into(), capacity: None, is_link: false, is_result: false }])].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(4, r#"
768	9aed04341a	lcall	x	true	-	6708:1261	170
773	09c0	or	or ax, ax	false	-	-	512
775	7405	je	je 0x30e	false	782	-	260
777	55	push	push bp	false	-	-	609
779	e8f20f	call	0x400	false	1024	-	62
"#,
        SpanCtx {
            helpers: [(1261, HelperMirror { name: "ioresult".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![768, 1024],
            entries: [(3003, [(1024, "P0400".into())].into())].into(),
            paragraph: 3003,
            body_start: 768,
            body_end: 800,
            params: [(1024, vec![ParamSlotMirror { offset: 6, size: 2, is_var: false, typename: "Boolean".into(), capacity: None, is_link: false, is_result: false }])].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(5, r#"
768	9aed04341a	lcall	x	true	-	6708:1261	170
773	09c0	or	or ax, ax	false	-	-	512
775	7405	je	je 0x30e	false	782	-	260
777	6a01	push	push 1	false	-	-	609
779	9a0000bbaa	lcall	x	true	-	2730:0	170
"#,
        SpanCtx {
            helpers: [(1261, HelperMirror { name: "ioresult".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![768, 1024],
            entries: [(3003, [(1024, "P0400".into())].into())].into(),
            paragraph: 3003,
            body_start: 768,
            body_end: 800,
            params: [(1024, vec![ParamSlotMirror { offset: 6, size: 2, is_var: false, typename: "Boolean".into(), capacity: None, is_link: false, is_result: false }])].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(6, r#"
768	9aed04341a	lcall	x	true	-	6708:1261	170
773	09c0	or	or ax, ax	false	-	-	512
775	7405	je	je 0x30e	false	782	-	260
777	6a01	push	push 1	false	-	-	609
779	e8f20f	call	0x400	false	1024	-	62
"#,
        SpanCtx {
            helpers: [(1261, HelperMirror { name: "ioresult".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![768, 1024],
            entries: [(3003, [(1024, "P0400".into())].into())].into(),
            paragraph: 3003,
            body_start: 768,
            body_end: 800,
            params: [(1024, vec![ParamSlotMirror { offset: 6, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }, ParamSlotMirror { offset: 8, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }])].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn ioresult_zero_opens_cond() {
    replay(0, r#"
768	9aed04341a	lcall	x	true	-	6708:1261	170
773	09c0	or	or ax, ax	false	-	-	512
775	756a	jne	jne 0x373	false	883	-	265
777	90	nop	nop	false	-	-	510
883	90	nop	nop	false	-	-	510
"#,
        SpanCtx {
            helpers: [(1261, HelperMirror { name: "ioresult".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 896,
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(768,(883,s22:  if IOResult = 0 then,777))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
768	9aed04341a	lcall	x	true	-	6708:1261	170
773	09c0	or	or ax, ax	false	-	-	512
775	0f85ff00	jne	jne 0x40a	false	1034	-	265
"#,
        SpanCtx {
            helpers: [(1261, HelperMirror { name: "ioresult".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 896,
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            span_set_memo: Some([768].into()),
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn str_eq_repeat_closes_loop() {
    replay(0, r#"
768	50	push	ax	false	-	-	609
769	bf5000	mov	di, 0x50	false	-	-	460
772	1e	push	ds	false	-	-	609
773	57	push	di	false	-	-	609
774	bf4200	mov	di, 0x42	false	-	-	460
777	0e	push	cs	false	-	-	609
778	57	push	di	false	-	-	609
779	9a5b0bae1b	lcall	x	true	-	7086:2907	170
784	75ee	jne	0x300	false	768	-	265
"#,
        SpanCtx {
            helpers: [(2907, HelperMirror { name: "str_eq".into(), pops: 8, framed: false, note: "".into() })].into(),
            variables: [(80, ("S".into(), "string".into()))].into(),
            record_text: [(66, b"\x78".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 786,
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[(769,(768,786,s16:  until S = 'x';))],[],[],[],[],[],[66],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn chain_dead_slot_commits() {
    replay(0, r#"
768	8dbe00fd	lea	di, [bp - 0x300]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf4200	mov	di, 0x42	false	-	-	460
777	0e	push	cs	false	-	-	609
778	57	push	di	false	-	-	609
779	9a6a0aae1b	lcall	x	true	-	7086:2666	170
784	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
788	16	push	ss	false	-	-	609
789	57	push	di	false	-	-	609
790	9ae90aae1b	lcall	x	true	-	7086:2793	170
795	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
799	16	push	ss	false	-	-	609
800	57	push	di	false	-	-	609
801	b8ff00	mov	ax, 0xff	false	-	-	460
804	50	push	ax	false	-	-	609
805	9a840aae1b	lcall	x	true	-	7086:2692	170
"#,
        SpanCtx {
            helpers: [(2666, HelperMirror { name: "str_copy".into(), pops: 8, framed: false, note: "".into() }), (2793, HelperMirror { name: "str_append".into(), pops: 8, framed: false, note: "".into() }), (2692, HelperMirror { name: "str_insert".into(), pops: 8, framed: false, note: "".into() })].into(),
            record_text: [(66, b"\x2a".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 810,
            frame_locals: [(768, ("LT".into(), "string".into())), (512, ("LD".into(), "string".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(810,[s17:  LD := '*' + LD;]))],[],[],[],[],[],[],[],[],[],[66],[],[])",
        "([1],[],[(768,1)],[],[],[],true)",
    );
}

#[test]
fn chain_live_temp_declines() {
    replay(0, r#"
768	8dbe00fd	lea	di, [bp - 0x300]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf4200	mov	di, 0x42	false	-	-	460
777	0e	push	cs	false	-	-	609
778	57	push	di	false	-	-	609
779	9a6a0aae1b	lcall	x	true	-	7086:2666	170
784	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
788	16	push	ss	false	-	-	609
789	57	push	di	false	-	-	609
790	9ae90aae1b	lcall	x	true	-	7086:2793	170
795	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
799	16	push	ss	false	-	-	609
800	57	push	di	false	-	-	609
801	b8ff00	mov	ax, 0xff	false	-	-	460
804	50	push	ax	false	-	-	609
805	9a840aae1b	lcall	x	true	-	7086:2692	170
810	8dbe00fd	lea	di, [bp - 0x300]	false	-	-	332
814	16	push	ss	false	-	-	609
815	57	push	di	false	-	-	609
"#,
        SpanCtx {
            helpers: [(2666, HelperMirror { name: "str_copy".into(), pops: 8, framed: false, note: "".into() }), (2793, HelperMirror { name: "str_append".into(), pops: 8, framed: false, note: "".into() }), (2692, HelperMirror { name: "str_insert".into(), pops: 8, framed: false, note: "".into() })].into(),
            variables: [(80, ("S".into(), "string".into()))].into(),
            record_text: [(66, b"\x2a".to_vec())].into(),
            run_order: vec![66],
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 816,
            frame_locals: [(768, ("LT".into(), "string".into())), (512, ("LD".into(), "string".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[s25:  if False then S := '*';],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn str_repeat_tolerates_forward_exit() {
    replay(0, r#"
768	50	push	ax	false	-	-	609
769	eb1d	jmp	0x320	false	800	-	172
771	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
775	16	push	ss	false	-	-	609
776	57	push	di	false	-	-	609
777	bf4200	mov	di, 0x42	false	-	-	460
780	0e	push	cs	false	-	-	609
781	57	push	di	false	-	-	609
782	9a5b0bae1b	lcall	x	true	-	7086:2907	170
787	75eb	jne	0x300	false	768	-	265
789	50	push	bx	false	-	-	609
800	53	push	bx	false	-	-	609
"#,
        SpanCtx {
            helpers: [(2907, HelperMirror { name: "str_eq".into(), pops: 8, framed: false, note: "".into() })].into(),
            record_text: [(66, b"\x40".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 801,
            frame_locals: [(512, ("L200".into(), "string".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[(771,(768,789,s19:  until L200 = '@';))],[],[],[],[],[],[66],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn chain_conditional_entry_commits() {
    replay(0, r#"
752	807e0600	cmp	byte ptr [bp + 6], 0	false	-	-	105
756	750a	jne	0x300	false	768	-	265
758	eb48	jmp	0x340	false	832	-	172
768	8dbe00fd	lea	di, [bp - 0x300]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf4200	mov	di, 0x42	false	-	-	460
777	0e	push	cs	false	-	-	609
778	57	push	di	false	-	-	609
779	9a6a0aae1b	lcall	x	true	-	7086:2666	170
784	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
788	16	push	ss	false	-	-	609
789	57	push	di	false	-	-	609
790	9ae90aae1b	lcall	x	true	-	7086:2793	170
795	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
799	16	push	ss	false	-	-	609
800	57	push	di	false	-	-	609
801	b8ff00	mov	ax, 0xff	false	-	-	460
804	50	push	ax	false	-	-	609
805	9a840aae1b	lcall	x	true	-	7086:2692	170
832	50	push	ax	false	-	-	609
"#,
        SpanCtx {
            helpers: [(2666, HelperMirror { name: "str_copy".into(), pops: 8, framed: false, note: "".into() }), (2793, HelperMirror { name: "str_append".into(), pops: 8, framed: false, note: "".into() }), (2692, HelperMirror { name: "str_insert".into(), pops: 8, framed: false, note: "".into() })].into(),
            record_text: [(66, b"\x2a".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![752],
            paragraph: -1,
            body_start: 752,
            body_end: 833,
            frame_locals: [(768, ("LT".into(), "string".into())), (512, ("LD".into(), "string".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(810,[s17:  LD := '*' + LD;]))],[],[],[],[],[],[],[],[],[],[66],[],[])",
        "([1],[],[(768,1)],[],[],[],true)",
    );
}

#[test]
fn param_call_names_const_arg() {
    replay(0, r#"
768	bf4200	mov	di, 0x42	false	-	-	460
771	0e	push	cs	false	-	-	609
772	57	push	di	false	-	-	609
773	0e	push	cs	false	-	-	609
774	e8f70f	call	0x400	false	1024	-	62
777	5d	pop	bp	false	-	-	585
"#,
        SpanCtx {
            record_text: [(66, b"\x70\x6f\x6d\x6f\x63".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768, 1024],
            entries: [(3415, [(1024, "P0400".into())].into())].into(),
            own_entries: [(3415, [(1024, "P0400".into())].into())].into(),
            paragraph: 3415,
            body_start: 768,
            body_end: 778,
            params: [(1024, vec![ParamSlotMirror { offset: 6, size: 4, is_var: false, typename: "string".into(), capacity: None, is_link: false, is_result: false }])].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(777,[s17:  P0400('pomoc');]))],[],[],[],[],[],[],[],[],[],[66],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn frame_long_renders_integer() {
    replay(0, r#"
768	bf0200	mov	di, 2	false	-	-	460
771	1e	push	ds	false	-	-	609
772	57	push	di	false	-	-	609
773	bf4200	mov	di, 0x42	false	-	-	460
776	0e	push	cs	false	-	-	609
777	57	push	di	false	-	-	609
778	31c0	xor	ax, ax	false	-	-	1503
780	50	push	ax	false	-	-	609
781	9a6409ae1b	lcall	x	true	-	7086:2404	170
786	8b8600fe	mov	ax, word ptr [bp - 0x200]	false	-	-	460
790	99	cdq		false	-	-	64
791	52	push	dx	false	-	-	609
792	50	push	ax	false	-	-	609
793	31c0	xor	ax, ax	false	-	-	1503
795	50	push	ax	false	-	-	609
796	9aec09ae1b	lcall	x	true	-	7086:2540	170
801	9a4008ae1b	lcall	x	true	-	7086:2112	170
806	9af404ae1b	lcall	x	true	-	7086:1268	170
"#,
        SpanCtx {
            helpers: [(2404, HelperMirror { name: "text_write_str".into(), pops: 10, framed: false, note: "".into() }), (2540, HelperMirror { name: "text_write_long".into(), pops: 8, framed: false, note: "".into() }), (2112, HelperMirror { name: "text_writeln".into(), pops: 6, framed: false, note: "".into() }), (1268, HelperMirror { name: "io_check".into(), pops: 0, framed: false, note: "".into() })].into(),
            variables: [(2, ("F".into(), "text".into()))].into(),
            record_text: [(66, b"\x73".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768],
            paragraph: -1,
            body_start: 768,
            body_end: 811,
            frame_locals: [(512, ("L512".into(), "integer".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(811,[s24:  WriteLn(F, 's', L512);]))],[],[],[],[],[],[],[],[],[],[66],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn word_table_store_covers_value_and_zero() {
    replay(0, r#"
256	8b86fcf9	mov	ax, word ptr [bp - 0x604]	false	-	-	460
260	8bbefef9	mov	di, word ptr [bp - 0x602]	false	-	-	460
264	d1e7	shl	di, 1	false	-	-	683
266	89853237	mov	word ptr [di + 0x3732], ax	false	-	-	460
"#,
        SpanCtx {
            variables: [(14130, ("G3732".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(257, ("L257".into(), "byte".into())), (1538, ("L1538".into(), "word".into())), (1540, ("L1540".into(), "word".into()))].into(),
            table_layouts: [(14130, (31, 2, "integer".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(256,(270,[s24:  G3732[L1538] := L1540;]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
256	8a86fffe	mov	al, byte ptr [bp - 0x101]	false	-	-	460
260	30e4	xor	ah, ah	false	-	-	1503
262	8bf8	mov	di, ax	false	-	-	460
264	d1e7	shl	di, 1	false	-	-	683
266	31c0	xor	ax, ax	false	-	-	1503
268	89853237	mov	word ptr [di + 0x3732], ax	false	-	-	460
"#,
        SpanCtx {
            variables: [(14130, ("G3732".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(257, ("L257".into(), "byte".into())), (1538, ("L1538".into(), "word".into())), (1540, ("L1540".into(), "word".into()))].into(),
            table_layouts: [(14130, (31, 2, "integer".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(256,(272,[s19:  G3732[L257] := 0;]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(2, r#"
256	8b86fcf9	mov	ax, word ptr [bp - 0x604]	false	-	-	460
260	8bbefef9	mov	di, word ptr [bp - 0x602]	false	-	-	460
264	d1e7	shl	di, 1	false	-	-	683
266	89853237	mov	word ptr [di + 0x3732], ax	false	-	-	460
"#,
        SpanCtx {
            variables: [(14130, ("G3732".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(1538, ("L1538".into(), "byte".into())), (1540, ("L1540".into(), "word".into()))].into(),
            table_layouts: [(14130, (31, 2, "integer".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn word_table_read_names_counter_and_dest() {
    replay(0, r#"
256	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
259	d1e7	shl	di, 1	false	-	-	683
261	8b853237	mov	ax, word ptr [di + 0x3732]	false	-	-	460
265	8946fc	mov	word ptr [bp - 4], ax	false	-	-	460
"#,
        SpanCtx {
            variables: [(14130, ("G3732".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(2, ("L2".into(), "word".into())), (4, ("L4".into(), "word".into()))].into(),
            table_layouts: [(14130, (31, 2, "integer".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(256,(268,[s18:  L4 := G3732[L2];]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
256	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
259	d1e7	shl	di, 1	false	-	-	683
261	8b853237	mov	ax, word ptr [di + 0x3732]	false	-	-	460
265	8946fc	mov	word ptr [bp - 4], ax	false	-	-	460
"#,
        SpanCtx {
            variables: [(14130, ("G3732".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(2, ("L2".into(), "byte".into())), (4, ("L4".into(), "word".into()))].into(),
            table_layouts: [(14130, (31, 2, "integer".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn word_table_sub_reads_and_writes() {
    replay(0, r#"
256	8a4606	mov	al, byte ptr [bp + 6]	false	-	-	460
259	30e4	xor	ah, ah	false	-	-	1503
261	8bd0	mov	dx, ax	false	-	-	460
263	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
266	d1e7	shl	di, 1	false	-	-	683
268	8b853237	mov	ax, word ptr [di + 0x3732]	false	-	-	460
272	2bc2	sub	ax, dx	false	-	-	715
274	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
277	d1e7	shl	di, 1	false	-	-	683
279	89853237	mov	word ptr [di + 0x3732], ax	false	-	-	460
"#,
        SpanCtx {
            variables: [(14130, ("G3732".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            slots: vec![ParamSlotMirror { offset: 6, size: 2, is_var: false, typename: "Byte".into(), capacity: None, is_link: false, is_result: false }],
            frame_locals: [(2, ("L2".into(), "word".into()))].into(),
            table_layouts: [(14130, (31, 2, "integer".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(256,(283,[s30:  G3732[L2] := G3732[L2] - A0;]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
256	8a4606	mov	al, byte ptr [bp + 6]	false	-	-	460
259	30e4	xor	ah, ah	false	-	-	1503
261	8bd0	mov	dx, ax	false	-	-	460
263	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
266	d1e7	shl	di, 1	false	-	-	683
268	8b853237	mov	ax, word ptr [di + 0x3732]	false	-	-	460
272	2bc2	sub	ax, dx	false	-	-	715
274	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
277	d1e7	shl	di, 1	false	-	-	683
279	89853237	mov	word ptr [di + 0x3732], ax	false	-	-	460
"#,
        SpanCtx {
            variables: [(14130, ("G3732".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(2, ("L2".into(), "word".into()))].into(),
            table_layouts: [(14130, (31, 2, "integer".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn word_table_goto_renders_break_jump() {
    replay(0, r#"
256	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
259	d1e7	shl	di, 1	false	-	-	683
261	83bd323700	cmp	word ptr [di + 0x3732], 0	false	-	-	105
266	7502	jne	0x10e	false	270	-	265
268	eb02	jmp	0x110	false	272	-	172
272	8b86fcf9	mov	ax, word ptr [bp - 0x604]	false	-	-	460
276	8bbefef9	mov	di, word ptr [bp - 0x602]	false	-	-	460
280	d1e7	shl	di, 1	false	-	-	683
282	89853237	mov	word ptr [di + 0x3732], ax	false	-	-	460
"#,
        SpanCtx {
            variables: [(14130, ("G3732".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(2, ("L2".into(), "word".into())), (1538, ("L1538".into(), "word".into())), (1540, ("L1540".into(), "word".into()))].into(),
            table_layouts: [(14130, (31, 2, "integer".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(272,(286,[s24:  G3732[L1538] := L1540;]))],[],[],[],[],[(256,(272,s35:  if G3732[L2] = 0 then goto L0110;,270))],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
256	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
259	d1e7	shl	di, 1	false	-	-	683
261	83bd323700	cmp	word ptr [di + 0x3732], 0	false	-	-	105
266	7502	jne	0x10e	false	270	-	265
268	eb02	jmp	0x110	false	272	-	172
272	8b86fcf9	mov	ax, word ptr [bp - 0x604]	false	-	-	460
276	8bbefef9	mov	di, word ptr [bp - 0x602]	false	-	-	460
280	d1e7	shl	di, 1	false	-	-	683
282	89853237	mov	word ptr [di + 0x3732], ax	false	-	-	460
"#,
        SpanCtx {
            variables: [(14130, ("G3732".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(2, ("L2".into(), "byte".into())), (1538, ("L1538".into(), "word".into())), (1540, ("L1540".into(), "word".into()))].into(),
            table_layouts: [(14130, (31, 2, "integer".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(272,(286,[s24:  G3732[L1538] := L1540;]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn word_table_if_commits_short_join() {
    replay(0, r#"
256	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
259	d1e7	shl	di, 1	false	-	-	683
261	83bd323700	cmp	word ptr [di + 0x3732], 0	false	-	-	105
266	7d0e	jge	0x11a	false	282	-	261
268	8b86fcf9	mov	ax, word ptr [bp - 0x604]	false	-	-	460
272	8bbefef9	mov	di, word ptr [bp - 0x602]	false	-	-	460
276	d1e7	shl	di, 1	false	-	-	683
278	89853237	mov	word ptr [di + 0x3732], ax	false	-	-	460
282	90	nop		false	-	-	510
"#,
        SpanCtx {
            variables: [(14130, ("G3732".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(2, ("L2".into(), "word".into())), (1538, ("L1538".into(), "word".into())), (1540, ("L1540".into(), "word".into()))].into(),
            table_layouts: [(14130, (31, 2, "integer".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(268,(282,[s24:  G3732[L1538] := L1540;]))],[(256,(282,s23:  if G3732[L2] < 0 then,268))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn byte_table_store_covers_imm() {
    replay(0, r#"
256	8bbefef9	mov	di, word ptr [bp - 0x602]	false	-	-	460
260	c685ad3701	mov	byte ptr [di + 0x37ad], 1	false	-	-	460
"#,
        SpanCtx {
            variables: [(14253, ("G37AD".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(1, ("L1".into(), "byte".into())), (2, ("L2".into(), "word".into())), (1538, ("L1538".into(), "word".into()))].into(),
            table_layouts: [(14253, (61, 1, "byte".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(256,(265,[s20:  G37AD[L1538] := 1;]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
256	8bbefef9	mov	di, word ptr [bp - 0x602]	false	-	-	460
260	c685ad3701	mov	byte ptr [di + 0x37ad], 1	false	-	-	460
"#,
        SpanCtx {
            variables: [(14253, ("G37AD".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(1538, ("L1538".into(), "byte".into()))].into(),
            table_layouts: [(14253, (61, 1, "byte".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn byte_table_goto_renders_break_jump() {
    replay(0, r#"
256	8a46ff	mov	al, byte ptr [bp - 1]	false	-	-	460
259	30e4	xor	ah, ah	false	-	-	1503
261	8bf8	mov	di, ax	false	-	-	460
263	80bdad3700	cmp	byte ptr [di + 0x37ad], 0	false	-	-	105
268	7502	jne	0x110	false	272	-	265
270	eb01	jmp	0x111	false	273	-	172
272	90	nop		false	-	-	510
273	8bbefef9	mov	di, word ptr [bp - 0x602]	false	-	-	460
277	c685ad3701	mov	byte ptr [di + 0x37ad], 1	false	-	-	460
"#,
        SpanCtx {
            variables: [(14253, ("G37AD".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(1, ("L1".into(), "byte".into())), (2, ("L2".into(), "word".into())), (1538, ("L1538".into(), "word".into()))].into(),
            table_layouts: [(14253, (61, 1, "byte".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(273,(282,[s20:  G37AD[L1538] := 1;]))],[],[],[],[],[(256,(273,s35:  if G37AD[L1] = 0 then goto L0111;,272))],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn byte_table_if_commits_short_join() {
    replay(0, r#"
256	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
259	80bdad3700	cmp	byte ptr [di + 0x37ad], 0	false	-	-	105
264	740c	je	0x116	false	278	-	260
266	8bbefef9	mov	di, word ptr [bp - 0x602]	false	-	-	460
270	c685ad3701	mov	byte ptr [di + 0x37ad], 1	false	-	-	460
278	90	nop		false	-	-	510
"#,
        SpanCtx {
            variables: [(14253, ("G37AD".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 304,
            frame_locals: [(1, ("L1".into(), "byte".into())), (2, ("L2".into(), "word".into())), (1538, ("L1538".into(), "word".into()))].into(),
            table_layouts: [(14253, (61, 1, "byte".into(), None))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(266,(275,[s20:  G37AD[L1538] := 1;]))],[(256,(278,s24:  if G37AD[L2] <> 0 then,266))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn calldef_chain_renders_call() {
    replay(0, r#"
768	8dbe00fd	lea	di, [bp - 0x300]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	b80700	mov	ax, 7	false	-	-	460
777	50	push	ax	false	-	-	609
778	0e	push	cs	false	-	-	609
779	e8f500	call	0x400	false	1024	-	62
782	bf4200	mov	di, 0x42	false	-	-	460
785	0e	push	cs	false	-	-	609
786	57	push	di	false	-	-	609
787	9ae90aae1b	lcall	x	true	-	7086:2793	170
792	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
796	16	push	ss	false	-	-	609
797	57	push	di	false	-	-	609
798	b8ff00	mov	ax, 0xff	false	-	-	460
801	50	push	ax	false	-	-	609
802	9a840aae1b	lcall	x	true	-	7086:2692	170
"#,
        SpanCtx {
            helpers: [(2793, HelperMirror { name: "str_append".into(), pops: 8, framed: false, note: "".into() }), (2692, HelperMirror { name: "str_insert".into(), pops: 8, framed: false, note: "".into() })].into(),
            record_text: [(66, b"\x3b".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768, 1024],
            paragraph: 3415,
            body_start: 768,
            body_end: 807,
            params: [(1024, vec![ParamSlotMirror { offset: 10, size: 4, is_var: false, typename: "string".into(), capacity: None, is_link: false, is_result: true }, ParamSlotMirror { offset: 6, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }])].into(),
            frame_locals: [(768, ("LT".into(), "string".into())), (512, ("LD".into(), "string".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(807,[s23:  LD := P0400(7) + ';';]))],[],[],[],[],[],[],[],[],[],[66],[],[])",
        "([1],[],[(768,1)],[],[],[],true)",
    );
}

#[test]
fn calldef_append_chain_renders_call_result() {
    replay(0, r#"
768	8dbe00fd	lea	di, [bp - 0x300]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf5000	mov	di, 0x50	false	-	-	460
777	1e	push	ds	false	-	-	609
778	57	push	di	false	-	-	609
779	9a6a0aae1b	lcall	x	true	-	7086:2666	170
784	8dbe00fb	lea	di, [bp - 0x500]	false	-	-	332
788	16	push	ss	false	-	-	609
789	57	push	di	false	-	-	609
790	b80700	mov	ax, 7	false	-	-	460
793	50	push	ax	false	-	-	609
794	0e	push	cs	false	-	-	609
795	e8e200	call	0x400	false	1024	-	62
798	9ae90aae1b	lcall	x	true	-	7086:2793	170
803	bf4200	mov	di, 0x42	false	-	-	460
806	0e	push	cs	false	-	-	609
807	57	push	di	false	-	-	609
808	9ae90aae1b	lcall	x	true	-	7086:2793	170
813	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
817	16	push	ss	false	-	-	609
818	57	push	di	false	-	-	609
819	b8ff00	mov	ax, 0xff	false	-	-	460
822	50	push	ax	false	-	-	609
823	9a840aae1b	lcall	x	true	-	7086:2692	170
"#,
        SpanCtx {
            helpers: [(2666, HelperMirror { name: "str_copy".into(), pops: 4, framed: false, note: "".into() }), (2793, HelperMirror { name: "str_append".into(), pops: 4, framed: false, note: "".into() }), (2692, HelperMirror { name: "str_insert".into(), pops: 10, framed: false, note: "".into() })].into(),
            variables: [(80, ("S".into(), "string".into()))].into(),
            record_text: [(66, b"\x3b".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768, 1024],
            paragraph: 3415,
            body_start: 768,
            body_end: 828,
            params: [(1024, vec![ParamSlotMirror { offset: 8, size: 4, is_var: false, typename: "string".into(), capacity: None, is_link: false, is_result: true }, ParamSlotMirror { offset: 6, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }])].into(),
            frame_locals: [(768, ("LT".into(), "string".into())), (512, ("LD".into(), "string".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(828,[s33:  LD := Concat(S, P0400(7), ';');]))],[],[],[],[],[],[],[],[],[],[66],[],[])",
        "([2],[],[(768,2)],[],[],[],true)",
    );
}

#[test]
fn table_source_chain_renders_element() {
    replay(0, r#"
768	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf4200	mov	di, 0x42	false	-	-	460
777	0e	push	cs	false	-	-	609
778	57	push	di	false	-	-	609
779	9a6a0aae1b	lcall	x	true	-	7086:2666	170
784	8b86f2fb	mov	ax, word ptr [bp - 0x40e]	false	-	-	460
788	2dc800	sub	ax, 0xc8	false	-	-	715
791	ba1f00	mov	dx, 0x1f	false	-	-	460
794	f7e2	mul	dx	false	-	-	498
796	8bf8	mov	di, ax	false	-	-	460
798	81c77b45	add	di, 0x457b	false	-	-	8
802	1e	push	ds	false	-	-	609
803	57	push	di	false	-	-	609
804	9ae90aae1b	lcall	x	true	-	7086:2793	170
809	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
813	16	push	ss	false	-	-	609
814	57	push	di	false	-	-	609
815	b8ff00	mov	ax, 0xff	false	-	-	460
818	50	push	ax	false	-	-	609
819	9a840aae1b	lcall	x	true	-	7086:2692	170
"#,
        SpanCtx {
            helpers: [(2666, HelperMirror { name: "str_copy".into(), pops: 4, framed: false, note: "".into() }), (2793, HelperMirror { name: "str_append".into(), pops: 4, framed: false, note: "".into() }), (2692, HelperMirror { name: "str_insert".into(), pops: 10, framed: false, note: "".into() })].into(),
            variables: [(17787, ("T".into(), "table".into()))].into(),
            record_text: [(66, b"\x2a".to_vec())].into(),
            run_order: vec![66],
            run_ranges: vec![(64, 80)],
            spans: vec![768],
            paragraph: 3415,
            body_start: 768,
            body_end: 828,
            frame_locals: [(256, ("LO".into(), "string".into())), (512, ("LT".into(), "string".into())), (1038, ("L1038".into(), "word".into()))].into(),
            frame_caps: [(256, 255)].into(),
            table_layouts: [(17787, (11, 31, "string".into(), Some(30)))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(768,(824,[s29:  LO := '*' + T[L1038 - 200];]))],[],[],[],[],[],[],[],[],[],[66],[],[])",
        "([1],[],[(512,1)],[],[],[],true)",
    );
}

#[test]
fn bare_goto_converts_unpaired_transfer() {
    replay(0, r#"
256	90	nop	nop	false	-	-	510
257	eb01	jmp	0x104	false	260	-	172
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [].into())].into(),
            own_entries: [(-1, [].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 260,
            params: [(256, vec![])].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[(257,(260,s7:  Exit;,259))],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
256	7402	je	0x104	false	260	-	260
258	eb02	jmp	0x106	false	262	-	172
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [].into())].into(),
            own_entries: [(-1, [].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 260,
            params: [(256, vec![])].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            span_set_memo: Some([256].into()),
            ret_of_memo: Some([(256, 0)].into()),
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn guard_goto_flips_to_far_then() {
    replay(0, r#"
256	833e520005	cmp	word ptr [0x52], 5	false	-	-	105
261	7503	jne	0x10a	false	266	-	265
263	e9f600	jmp	0x200	false	512	-	172
266	90	nop	nop	false	-	-	510
267	90	nop	nop	false	-	-	510
268	90	nop	nop	false	-	-	510
269	90	nop	nop	false	-	-	510
270	90	nop	nop	false	-	-	510
271	90	nop	nop	false	-	-	510
272	90	nop	nop	false	-	-	510
273	90	nop	nop	false	-	-	510
274	90	nop	nop	false	-	-	510
275	90	nop	nop	false	-	-	510
276	90	nop	nop	false	-	-	510
277	90	nop	nop	false	-	-	510
278	90	nop	nop	false	-	-	510
279	90	nop	nop	false	-	-	510
280	90	nop	nop	false	-	-	510
281	90	nop	nop	false	-	-	510
282	90	nop	nop	false	-	-	510
283	90	nop	nop	false	-	-	510
284	90	nop	nop	false	-	-	510
285	90	nop	nop	false	-	-	510
286	90	nop	nop	false	-	-	510
287	90	nop	nop	false	-	-	510
288	90	nop	nop	false	-	-	510
289	90	nop	nop	false	-	-	510
290	90	nop	nop	false	-	-	510
291	90	nop	nop	false	-	-	510
292	90	nop	nop	false	-	-	510
293	90	nop	nop	false	-	-	510
294	90	nop	nop	false	-	-	510
295	90	nop	nop	false	-	-	510
296	90	nop	nop	false	-	-	510
297	90	nop	nop	false	-	-	510
298	90	nop	nop	false	-	-	510
299	90	nop	nop	false	-	-	510
300	90	nop	nop	false	-	-	510
301	90	nop	nop	false	-	-	510
302	90	nop	nop	false	-	-	510
303	90	nop	nop	false	-	-	510
304	90	nop	nop	false	-	-	510
305	90	nop	nop	false	-	-	510
306	90	nop	nop	false	-	-	510
307	90	nop	nop	false	-	-	510
308	90	nop	nop	false	-	-	510
309	90	nop	nop	false	-	-	510
310	90	nop	nop	false	-	-	510
311	90	nop	nop	false	-	-	510
312	90	nop	nop	false	-	-	510
313	90	nop	nop	false	-	-	510
314	90	nop	nop	false	-	-	510
315	90	nop	nop	false	-	-	510
316	90	nop	nop	false	-	-	510
317	90	nop	nop	false	-	-	510
318	90	nop	nop	false	-	-	510
319	90	nop	nop	false	-	-	510
320	90	nop	nop	false	-	-	510
321	90	nop	nop	false	-	-	510
322	90	nop	nop	false	-	-	510
323	90	nop	nop	false	-	-	510
324	90	nop	nop	false	-	-	510
325	90	nop	nop	false	-	-	510
326	90	nop	nop	false	-	-	510
327	90	nop	nop	false	-	-	510
328	90	nop	nop	false	-	-	510
329	90	nop	nop	false	-	-	510
330	90	nop	nop	false	-	-	510
331	90	nop	nop	false	-	-	510
332	90	nop	nop	false	-	-	510
333	90	nop	nop	false	-	-	510
334	90	nop	nop	false	-	-	510
335	90	nop	nop	false	-	-	510
336	90	nop	nop	false	-	-	510
337	90	nop	nop	false	-	-	510
338	90	nop	nop	false	-	-	510
339	90	nop	nop	false	-	-	510
340	90	nop	nop	false	-	-	510
341	90	nop	nop	false	-	-	510
342	90	nop	nop	false	-	-	510
343	90	nop	nop	false	-	-	510
344	90	nop	nop	false	-	-	510
345	90	nop	nop	false	-	-	510
346	90	nop	nop	false	-	-	510
347	90	nop	nop	false	-	-	510
348	90	nop	nop	false	-	-	510
349	90	nop	nop	false	-	-	510
350	90	nop	nop	false	-	-	510
351	90	nop	nop	false	-	-	510
352	90	nop	nop	false	-	-	510
353	90	nop	nop	false	-	-	510
354	90	nop	nop	false	-	-	510
355	90	nop	nop	false	-	-	510
356	90	nop	nop	false	-	-	510
357	90	nop	nop	false	-	-	510
358	90	nop	nop	false	-	-	510
359	90	nop	nop	false	-	-	510
360	90	nop	nop	false	-	-	510
361	90	nop	nop	false	-	-	510
362	90	nop	nop	false	-	-	510
363	90	nop	nop	false	-	-	510
364	90	nop	nop	false	-	-	510
365	90	nop	nop	false	-	-	510
366	90	nop	nop	false	-	-	510
367	90	nop	nop	false	-	-	510
368	90	nop	nop	false	-	-	510
369	90	nop	nop	false	-	-	510
370	90	nop	nop	false	-	-	510
371	90	nop	nop	false	-	-	510
372	90	nop	nop	false	-	-	510
373	90	nop	nop	false	-	-	510
374	90	nop	nop	false	-	-	510
375	90	nop	nop	false	-	-	510
376	90	nop	nop	false	-	-	510
377	90	nop	nop	false	-	-	510
378	90	nop	nop	false	-	-	510
379	90	nop	nop	false	-	-	510
380	90	nop	nop	false	-	-	510
381	90	nop	nop	false	-	-	510
382	90	nop	nop	false	-	-	510
383	90	nop	nop	false	-	-	510
384	90	nop	nop	false	-	-	510
385	90	nop	nop	false	-	-	510
386	90	nop	nop	false	-	-	510
387	90	nop	nop	false	-	-	510
388	90	nop	nop	false	-	-	510
389	90	nop	nop	false	-	-	510
390	90	nop	nop	false	-	-	510
391	90	nop	nop	false	-	-	510
392	90	nop	nop	false	-	-	510
393	90	nop	nop	false	-	-	510
394	90	nop	nop	false	-	-	510
395	90	nop	nop	false	-	-	510
396	90	nop	nop	false	-	-	510
397	90	nop	nop	false	-	-	510
398	90	nop	nop	false	-	-	510
399	90	nop	nop	false	-	-	510
400	90	nop	nop	false	-	-	510
401	90	nop	nop	false	-	-	510
402	90	nop	nop	false	-	-	510
403	90	nop	nop	false	-	-	510
404	90	nop	nop	false	-	-	510
405	90	nop	nop	false	-	-	510
406	90	nop	nop	false	-	-	510
407	90	nop	nop	false	-	-	510
408	90	nop	nop	false	-	-	510
409	90	nop	nop	false	-	-	510
410	90	nop	nop	false	-	-	510
411	90	nop	nop	false	-	-	510
412	90	nop	nop	false	-	-	510
413	90	nop	nop	false	-	-	510
414	90	nop	nop	false	-	-	510
415	90	nop	nop	false	-	-	510
416	90	nop	nop	false	-	-	510
417	90	nop	nop	false	-	-	510
418	90	nop	nop	false	-	-	510
419	90	nop	nop	false	-	-	510
420	90	nop	nop	false	-	-	510
421	90	nop	nop	false	-	-	510
422	90	nop	nop	false	-	-	510
423	90	nop	nop	false	-	-	510
424	90	nop	nop	false	-	-	510
425	90	nop	nop	false	-	-	510
426	90	nop	nop	false	-	-	510
427	90	nop	nop	false	-	-	510
428	90	nop	nop	false	-	-	510
429	90	nop	nop	false	-	-	510
430	90	nop	nop	false	-	-	510
431	90	nop	nop	false	-	-	510
432	90	nop	nop	false	-	-	510
433	90	nop	nop	false	-	-	510
434	90	nop	nop	false	-	-	510
435	90	nop	nop	false	-	-	510
436	90	nop	nop	false	-	-	510
437	90	nop	nop	false	-	-	510
438	90	nop	nop	false	-	-	510
439	90	nop	nop	false	-	-	510
440	90	nop	nop	false	-	-	510
441	90	nop	nop	false	-	-	510
442	90	nop	nop	false	-	-	510
443	90	nop	nop	false	-	-	510
444	90	nop	nop	false	-	-	510
445	90	nop	nop	false	-	-	510
446	90	nop	nop	false	-	-	510
447	90	nop	nop	false	-	-	510
448	90	nop	nop	false	-	-	510
449	90	nop	nop	false	-	-	510
450	90	nop	nop	false	-	-	510
451	90	nop	nop	false	-	-	510
452	90	nop	nop	false	-	-	510
453	90	nop	nop	false	-	-	510
454	90	nop	nop	false	-	-	510
455	90	nop	nop	false	-	-	510
456	90	nop	nop	false	-	-	510
457	90	nop	nop	false	-	-	510
458	90	nop	nop	false	-	-	510
459	90	nop	nop	false	-	-	510
460	90	nop	nop	false	-	-	510
461	90	nop	nop	false	-	-	510
462	90	nop	nop	false	-	-	510
463	90	nop	nop	false	-	-	510
464	90	nop	nop	false	-	-	510
465	90	nop	nop	false	-	-	510
466	90	nop	nop	false	-	-	510
467	90	nop	nop	false	-	-	510
468	90	nop	nop	false	-	-	510
469	90	nop	nop	false	-	-	510
470	90	nop	nop	false	-	-	510
471	90	nop	nop	false	-	-	510
472	90	nop	nop	false	-	-	510
473	90	nop	nop	false	-	-	510
474	90	nop	nop	false	-	-	510
475	90	nop	nop	false	-	-	510
476	90	nop	nop	false	-	-	510
477	90	nop	nop	false	-	-	510
478	90	nop	nop	false	-	-	510
479	90	nop	nop	false	-	-	510
480	90	nop	nop	false	-	-	510
481	90	nop	nop	false	-	-	510
482	90	nop	nop	false	-	-	510
483	90	nop	nop	false	-	-	510
484	90	nop	nop	false	-	-	510
485	90	nop	nop	false	-	-	510
486	90	nop	nop	false	-	-	510
487	90	nop	nop	false	-	-	510
488	90	nop	nop	false	-	-	510
489	90	nop	nop	false	-	-	510
490	90	nop	nop	false	-	-	510
491	90	nop	nop	false	-	-	510
492	90	nop	nop	false	-	-	510
493	90	nop	nop	false	-	-	510
494	90	nop	nop	false	-	-	510
495	90	nop	nop	false	-	-	510
496	90	nop	nop	false	-	-	510
497	90	nop	nop	false	-	-	510
498	90	nop	nop	false	-	-	510
499	90	nop	nop	false	-	-	510
500	90	nop	nop	false	-	-	510
501	90	nop	nop	false	-	-	510
502	90	nop	nop	false	-	-	510
503	90	nop	nop	false	-	-	510
504	90	nop	nop	false	-	-	510
505	90	nop	nop	false	-	-	510
506	90	nop	nop	false	-	-	510
507	90	nop	nop	false	-	-	510
508	90	nop	nop	false	-	-	510
509	90	nop	nop	false	-	-	510
510	90	nop	nop	false	-	-	510
511	90	nop	nop	false	-	-	510
512	90	nop	nop	false	-	-	510
"#,
        SpanCtx {
            variables: [(82, ("V".into(), "word".into()))].into(),
            spans: vec![256],
            paragraph: -1,
            body_start: 256,
            body_end: 768,
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(512,s16:  if V <> 5 then,266))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
256	833e520005	cmp	word ptr [0x52], 5	false	-	-	105
261	7503	jne	0x10a	false	266	-	265
263	e94600	jmp	0x150	false	336	-	172
266	90	nop	nop	false	-	-	510
267	90	nop	nop	false	-	-	510
268	90	nop	nop	false	-	-	510
269	90	nop	nop	false	-	-	510
270	90	nop	nop	false	-	-	510
271	90	nop	nop	false	-	-	510
272	90	nop	nop	false	-	-	510
273	90	nop	nop	false	-	-	510
274	90	nop	nop	false	-	-	510
275	90	nop	nop	false	-	-	510
276	90	nop	nop	false	-	-	510
277	90	nop	nop	false	-	-	510
278	90	nop	nop	false	-	-	510
279	90	nop	nop	false	-	-	510
280	90	nop	nop	false	-	-	510
281	90	nop	nop	false	-	-	510
282	90	nop	nop	false	-	-	510
283	90	nop	nop	false	-	-	510
284	90	nop	nop	false	-	-	510
285	90	nop	nop	false	-	-	510
286	90	nop	nop	false	-	-	510
287	90	nop	nop	false	-	-	510
288	90	nop	nop	false	-	-	510
289	90	nop	nop	false	-	-	510
290	90	nop	nop	false	-	-	510
291	90	nop	nop	false	-	-	510
292	90	nop	nop	false	-	-	510
293	90	nop	nop	false	-	-	510
294	90	nop	nop	false	-	-	510
295	90	nop	nop	false	-	-	510
296	90	nop	nop	false	-	-	510
297	90	nop	nop	false	-	-	510
298	90	nop	nop	false	-	-	510
299	90	nop	nop	false	-	-	510
300	90	nop	nop	false	-	-	510
301	90	nop	nop	false	-	-	510
302	90	nop	nop	false	-	-	510
303	90	nop	nop	false	-	-	510
304	90	nop	nop	false	-	-	510
305	90	nop	nop	false	-	-	510
306	90	nop	nop	false	-	-	510
307	90	nop	nop	false	-	-	510
308	90	nop	nop	false	-	-	510
309	90	nop	nop	false	-	-	510
310	90	nop	nop	false	-	-	510
311	90	nop	nop	false	-	-	510
312	90	nop	nop	false	-	-	510
313	90	nop	nop	false	-	-	510
314	90	nop	nop	false	-	-	510
315	90	nop	nop	false	-	-	510
316	90	nop	nop	false	-	-	510
317	90	nop	nop	false	-	-	510
318	90	nop	nop	false	-	-	510
319	90	nop	nop	false	-	-	510
320	90	nop	nop	false	-	-	510
321	90	nop	nop	false	-	-	510
322	90	nop	nop	false	-	-	510
323	90	nop	nop	false	-	-	510
324	90	nop	nop	false	-	-	510
325	90	nop	nop	false	-	-	510
326	90	nop	nop	false	-	-	510
327	90	nop	nop	false	-	-	510
328	90	nop	nop	false	-	-	510
329	90	nop	nop	false	-	-	510
330	90	nop	nop	false	-	-	510
331	90	nop	nop	false	-	-	510
332	90	nop	nop	false	-	-	510
333	90	nop	nop	false	-	-	510
334	90	nop	nop	false	-	-	510
335	90	nop	nop	false	-	-	510
336	90	nop	nop	false	-	-	510
"#,
        SpanCtx {
            variables: [(82, ("V".into(), "word".into()))].into(),
            spans: vec![256],
            paragraph: -1,
            body_start: 256,
            body_end: 768,
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            span_set_memo: Some([256].into()),
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn flipped_guard_with_tail_and_single_reads_else() {
    replay(0, r#"
256	833e520005	cmp	word ptr [0x52], 5	false	-	-	105
261	7503	jne	0x10a	false	266	-	265
263	e9f600	jmp	0x200	false	512	-	172
266	90	nop	nop	false	-	-	510
267	90	nop	nop	false	-	-	510
268	90	nop	nop	false	-	-	510
269	90	nop	nop	false	-	-	510
270	90	nop	nop	false	-	-	510
271	90	nop	nop	false	-	-	510
272	90	nop	nop	false	-	-	510
273	90	nop	nop	false	-	-	510
274	90	nop	nop	false	-	-	510
275	90	nop	nop	false	-	-	510
276	90	nop	nop	false	-	-	510
277	90	nop	nop	false	-	-	510
278	90	nop	nop	false	-	-	510
279	90	nop	nop	false	-	-	510
280	90	nop	nop	false	-	-	510
281	90	nop	nop	false	-	-	510
282	90	nop	nop	false	-	-	510
283	90	nop	nop	false	-	-	510
284	90	nop	nop	false	-	-	510
285	90	nop	nop	false	-	-	510
286	90	nop	nop	false	-	-	510
287	90	nop	nop	false	-	-	510
288	90	nop	nop	false	-	-	510
289	90	nop	nop	false	-	-	510
290	90	nop	nop	false	-	-	510
291	90	nop	nop	false	-	-	510
292	90	nop	nop	false	-	-	510
293	90	nop	nop	false	-	-	510
294	90	nop	nop	false	-	-	510
295	90	nop	nop	false	-	-	510
296	90	nop	nop	false	-	-	510
297	90	nop	nop	false	-	-	510
298	90	nop	nop	false	-	-	510
299	90	nop	nop	false	-	-	510
300	90	nop	nop	false	-	-	510
301	90	nop	nop	false	-	-	510
302	90	nop	nop	false	-	-	510
303	90	nop	nop	false	-	-	510
304	90	nop	nop	false	-	-	510
305	90	nop	nop	false	-	-	510
306	90	nop	nop	false	-	-	510
307	90	nop	nop	false	-	-	510
308	90	nop	nop	false	-	-	510
309	90	nop	nop	false	-	-	510
310	90	nop	nop	false	-	-	510
311	90	nop	nop	false	-	-	510
312	90	nop	nop	false	-	-	510
313	90	nop	nop	false	-	-	510
314	90	nop	nop	false	-	-	510
315	90	nop	nop	false	-	-	510
316	90	nop	nop	false	-	-	510
317	90	nop	nop	false	-	-	510
318	90	nop	nop	false	-	-	510
319	90	nop	nop	false	-	-	510
320	90	nop	nop	false	-	-	510
321	90	nop	nop	false	-	-	510
322	90	nop	nop	false	-	-	510
323	90	nop	nop	false	-	-	510
324	90	nop	nop	false	-	-	510
325	90	nop	nop	false	-	-	510
326	90	nop	nop	false	-	-	510
327	90	nop	nop	false	-	-	510
328	90	nop	nop	false	-	-	510
329	90	nop	nop	false	-	-	510
330	90	nop	nop	false	-	-	510
331	90	nop	nop	false	-	-	510
332	90	nop	nop	false	-	-	510
333	90	nop	nop	false	-	-	510
334	90	nop	nop	false	-	-	510
335	90	nop	nop	false	-	-	510
336	90	nop	nop	false	-	-	510
337	90	nop	nop	false	-	-	510
338	90	nop	nop	false	-	-	510
339	90	nop	nop	false	-	-	510
340	90	nop	nop	false	-	-	510
341	90	nop	nop	false	-	-	510
342	90	nop	nop	false	-	-	510
343	90	nop	nop	false	-	-	510
344	90	nop	nop	false	-	-	510
345	90	nop	nop	false	-	-	510
346	90	nop	nop	false	-	-	510
347	90	nop	nop	false	-	-	510
348	90	nop	nop	false	-	-	510
349	90	nop	nop	false	-	-	510
350	90	nop	nop	false	-	-	510
351	90	nop	nop	false	-	-	510
352	90	nop	nop	false	-	-	510
353	90	nop	nop	false	-	-	510
354	90	nop	nop	false	-	-	510
355	90	nop	nop	false	-	-	510
356	90	nop	nop	false	-	-	510
357	90	nop	nop	false	-	-	510
358	90	nop	nop	false	-	-	510
359	90	nop	nop	false	-	-	510
360	90	nop	nop	false	-	-	510
361	90	nop	nop	false	-	-	510
362	90	nop	nop	false	-	-	510
363	90	nop	nop	false	-	-	510
364	90	nop	nop	false	-	-	510
365	90	nop	nop	false	-	-	510
366	90	nop	nop	false	-	-	510
367	90	nop	nop	false	-	-	510
368	90	nop	nop	false	-	-	510
369	90	nop	nop	false	-	-	510
370	90	nop	nop	false	-	-	510
371	90	nop	nop	false	-	-	510
372	90	nop	nop	false	-	-	510
373	90	nop	nop	false	-	-	510
374	90	nop	nop	false	-	-	510
375	90	nop	nop	false	-	-	510
376	90	nop	nop	false	-	-	510
377	90	nop	nop	false	-	-	510
378	90	nop	nop	false	-	-	510
379	90	nop	nop	false	-	-	510
380	90	nop	nop	false	-	-	510
381	90	nop	nop	false	-	-	510
382	90	nop	nop	false	-	-	510
383	90	nop	nop	false	-	-	510
384	90	nop	nop	false	-	-	510
385	90	nop	nop	false	-	-	510
386	90	nop	nop	false	-	-	510
387	90	nop	nop	false	-	-	510
388	90	nop	nop	false	-	-	510
389	90	nop	nop	false	-	-	510
390	90	nop	nop	false	-	-	510
391	90	nop	nop	false	-	-	510
392	90	nop	nop	false	-	-	510
393	90	nop	nop	false	-	-	510
394	90	nop	nop	false	-	-	510
395	90	nop	nop	false	-	-	510
396	90	nop	nop	false	-	-	510
397	90	nop	nop	false	-	-	510
398	90	nop	nop	false	-	-	510
399	90	nop	nop	false	-	-	510
400	90	nop	nop	false	-	-	510
401	90	nop	nop	false	-	-	510
402	90	nop	nop	false	-	-	510
403	90	nop	nop	false	-	-	510
404	90	nop	nop	false	-	-	510
405	90	nop	nop	false	-	-	510
406	90	nop	nop	false	-	-	510
407	90	nop	nop	false	-	-	510
408	90	nop	nop	false	-	-	510
409	90	nop	nop	false	-	-	510
410	90	nop	nop	false	-	-	510
411	90	nop	nop	false	-	-	510
412	90	nop	nop	false	-	-	510
413	90	nop	nop	false	-	-	510
414	90	nop	nop	false	-	-	510
415	90	nop	nop	false	-	-	510
416	90	nop	nop	false	-	-	510
417	90	nop	nop	false	-	-	510
418	90	nop	nop	false	-	-	510
419	90	nop	nop	false	-	-	510
420	90	nop	nop	false	-	-	510
421	90	nop	nop	false	-	-	510
422	90	nop	nop	false	-	-	510
423	90	nop	nop	false	-	-	510
424	90	nop	nop	false	-	-	510
425	90	nop	nop	false	-	-	510
426	90	nop	nop	false	-	-	510
427	90	nop	nop	false	-	-	510
428	90	nop	nop	false	-	-	510
429	90	nop	nop	false	-	-	510
430	90	nop	nop	false	-	-	510
431	90	nop	nop	false	-	-	510
432	90	nop	nop	false	-	-	510
433	90	nop	nop	false	-	-	510
434	90	nop	nop	false	-	-	510
435	90	nop	nop	false	-	-	510
436	90	nop	nop	false	-	-	510
437	90	nop	nop	false	-	-	510
438	90	nop	nop	false	-	-	510
439	90	nop	nop	false	-	-	510
440	90	nop	nop	false	-	-	510
441	90	nop	nop	false	-	-	510
442	90	nop	nop	false	-	-	510
443	90	nop	nop	false	-	-	510
444	90	nop	nop	false	-	-	510
445	90	nop	nop	false	-	-	510
446	90	nop	nop	false	-	-	510
447	90	nop	nop	false	-	-	510
448	90	nop	nop	false	-	-	510
449	90	nop	nop	false	-	-	510
450	90	nop	nop	false	-	-	510
451	90	nop	nop	false	-	-	510
452	90	nop	nop	false	-	-	510
453	90	nop	nop	false	-	-	510
454	90	nop	nop	false	-	-	510
455	90	nop	nop	false	-	-	510
456	90	nop	nop	false	-	-	510
457	90	nop	nop	false	-	-	510
458	90	nop	nop	false	-	-	510
459	90	nop	nop	false	-	-	510
460	90	nop	nop	false	-	-	510
461	90	nop	nop	false	-	-	510
462	90	nop	nop	false	-	-	510
463	90	nop	nop	false	-	-	510
464	90	nop	nop	false	-	-	510
465	90	nop	nop	false	-	-	510
466	90	nop	nop	false	-	-	510
467	90	nop	nop	false	-	-	510
468	90	nop	nop	false	-	-	510
469	90	nop	nop	false	-	-	510
470	90	nop	nop	false	-	-	510
471	90	nop	nop	false	-	-	510
472	90	nop	nop	false	-	-	510
473	90	nop	nop	false	-	-	510
474	90	nop	nop	false	-	-	510
475	90	nop	nop	false	-	-	510
476	90	nop	nop	false	-	-	510
477	90	nop	nop	false	-	-	510
478	90	nop	nop	false	-	-	510
479	90	nop	nop	false	-	-	510
480	90	nop	nop	false	-	-	510
481	90	nop	nop	false	-	-	510
482	90	nop	nop	false	-	-	510
483	90	nop	nop	false	-	-	510
484	90	nop	nop	false	-	-	510
485	90	nop	nop	false	-	-	510
486	90	nop	nop	false	-	-	510
487	90	nop	nop	false	-	-	510
488	90	nop	nop	false	-	-	510
489	90	nop	nop	false	-	-	510
490	90	nop	nop	false	-	-	510
491	90	nop	nop	false	-	-	510
492	90	nop	nop	false	-	-	510
493	90	nop	nop	false	-	-	510
494	90	nop	nop	false	-	-	510
495	90	nop	nop	false	-	-	510
496	90	nop	nop	false	-	-	510
497	90	nop	nop	false	-	-	510
498	90	nop	nop	false	-	-	510
499	90	nop	nop	false	-	-	510
500	90	nop	nop	false	-	-	510
501	90	nop	nop	false	-	-	510
502	90	nop	nop	false	-	-	510
503	90	nop	nop	false	-	-	510
504	90	nop	nop	false	-	-	510
505	90	nop	nop	false	-	-	510
506	90	nop	nop	false	-	-	510
507	90	nop	nop	false	-	-	510
508	90	nop	nop	false	-	-	510
509	90	nop	nop	false	-	-	510
510	eb03	jmp	0x203	false	515	-	172
512	90	nop	nop	false	-	-	510
513	90	nop	nop	false	-	-	510
514	90	nop	nop	false	-	-	510
515	90	nop	nop	false	-	-	510
"#,
        SpanCtx {
            variables: [(82, ("V".into(), "word".into()))].into(),
            spans: vec![256],
            paragraph: -1,
            body_start: 256,
            body_end: 768,
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(515,s16:  if V <> 5 then,266))],[(256,(512,515,510))],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn expr_chain_renders_concat_assign() {
    replay(0, r#"
0	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bf5000	mov	di, 0x50	false	-	-	460
9	1e	push	ds	false	-	-	609
10	57	push	di	false	-	-	609
11	9a6a0aae1b	lcall	x	true	-	7086:2666	170
16	bf0000	mov	di, 0	false	-	-	460
19	0e	push	cs	false	-	-	609
20	57	push	di	false	-	-	609
21	9ae90aae1b	lcall	x	true	-	7086:2793	170
26	bf5400	mov	di, 0x54	false	-	-	460
29	1e	push	ds	false	-	-	609
30	57	push	di	false	-	-	609
31	b8ff00	mov	ax, 0xff	false	-	-	460
34	50	push	ax	false	-	-	609
35	9a840aae1b	lcall	x	true	-	7086:2692	170
40	90	nop		false	-	-	510
"#,
        SpanCtx {
            helpers: [(2666, HelperMirror { name: "str_copy".into(), pops: 0, framed: false, note: "".into() }), (2793, HelperMirror { name: "str_append".into(), pops: 0, framed: false, note: "".into() }), (2692, HelperMirror { name: "str_insert".into(), pops: 0, framed: false, note: "".into() })].into(),
            variables: [(80, ("G0050".into(), "string".into())), (84, ("G0054".into(), "string".into()))].into(),
            record_text: [(0, b"\x78\x79".to_vec())].into(),
            run_order: vec![0],
            run_ranges: vec![(0, 99)],
            spans: vec![0],
            paragraph: 0,
            body_start: 0,
            body_end: 41,
            string_caps: [(84, 255)].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(0,(40,[s24:  G0054 := G0050 + 'xy';]))],[],[],[],[],[],[],[],[],[],[0],[],[])",
        "([1],[],[(256,1)],[],[],[],true)",
    );
    replay(1, r#"
0	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bf5000	mov	di, 0x50	false	-	-	460
9	1e	push	ds	false	-	-	609
10	57	push	di	false	-	-	609
11	9a6a0aae1b	lcall	x	true	-	7086:2666	170
16	bf0000	mov	di, 0	false	-	-	460
19	0e	push	cs	false	-	-	609
20	57	push	di	false	-	-	609
21	9ae90aae1b	lcall	x	true	-	7086:2793	170
26	bf5400	mov	di, 0x54	false	-	-	460
29	1e	push	ds	false	-	-	609
30	57	push	di	false	-	-	609
31	b8ff00	mov	ax, 0xff	false	-	-	460
"#,
        SpanCtx {
            helpers: [(2666, HelperMirror { name: "str_copy".into(), pops: 0, framed: false, note: "".into() }), (2793, HelperMirror { name: "str_append".into(), pops: 0, framed: false, note: "".into() }), (2692, HelperMirror { name: "str_insert".into(), pops: 0, framed: false, note: "".into() })].into(),
            variables: [(80, ("G0050".into(), "string".into())), (84, ("G0054".into(), "string".into()))].into(),
            record_text: [(0, b"\x78\x79".to_vec())].into(),
            run_order: vec![0],
            run_ranges: vec![(0, 99)],
            spans: vec![0],
            paragraph: 0,
            body_start: 0,
            body_end: 41,
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[s28:  if False then Write('xy');],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn temp_rows_render_params() {
    replay(0, r#"
0	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bf0000	mov	di, 0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9a5b0bae1b	lcall	x	true	-	7086:2304	170
16	7502	jne	x	false	20	-	265
18	31c0	xor	ax, ax	false	-	-	1503
20	90	nop		false	-	-	510
"#,
        SpanCtx {
            helpers: [(2304, HelperMirror { name: "str_eq".into(), pops: 0, framed: false, note: "".into() }), (2305, HelperMirror { name: "text_write_str".into(), pops: 0, framed: false, note: "".into() }), (2306, HelperMirror { name: "text_writeln".into(), pops: 0, framed: false, note: "".into() }), (2307, HelperMirror { name: "io_check".into(), pops: 0, framed: false, note: "".into() })].into(),
            record_text: [(0, b"\x78".to_vec())].into(),
            run_order: vec![0],
            run_ranges: vec![(0, 99)],
            spans: vec![0],
            paragraph: 0,
            body_start: 0,
            body_end: 21,
            param_temps: [(256, "A0".into())].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(0,(20,s18:  if A0 = 'x' then,18))],[],[],[],[],[],[],[],[],[0],[],[])",
        "([0],[(256,s2:A0)],[],[],[],[],true)",
    );
    replay(1, r#"
0	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bf0000	mov	di, 0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9a5b0bae1b	lcall	x	true	-	7086:2304	170
16	7502	jne	x	false	20	-	265
18	31c0	xor	ax, ax	false	-	-	1503
20	90	nop		false	-	-	510
"#,
        SpanCtx {
            helpers: [(2304, HelperMirror { name: "str_eq".into(), pops: 0, framed: false, note: "".into() }), (2305, HelperMirror { name: "text_write_str".into(), pops: 0, framed: false, note: "".into() }), (2306, HelperMirror { name: "text_writeln".into(), pops: 0, framed: false, note: "".into() }), (2307, HelperMirror { name: "io_check".into(), pops: 0, framed: false, note: "".into() })].into(),
            record_text: [(0, b"\x78".to_vec())].into(),
            run_order: vec![0],
            run_ranges: vec![(0, 99)],
            spans: vec![0],
            paragraph: 0,
            body_start: 0,
            body_end: 21,
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "null",
        "([0],[],[],[],[],[],true)",
    );
    replay(2, r#"
0	bf5200	mov	di, 0x52	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
9	16	push	ss	false	-	-	609
10	57	push	di	false	-	-	609
11	31c0	xor	ax, ax	false	-	-	1503
13	50	push	ax	false	-	-	609
14	9add050400	lcall	x	true	-	4:2305	170
19	9a91020400	lcall	x	true	-	4:2306	170
24	9af4040400	lcall	x	true	-	4:2307	170
"#,
        SpanCtx {
            helpers: [(2304, HelperMirror { name: "str_eq".into(), pops: 0, framed: false, note: "".into() }), (2305, HelperMirror { name: "text_write_str".into(), pops: 0, framed: false, note: "".into() }), (2306, HelperMirror { name: "text_writeln".into(), pops: 0, framed: false, note: "".into() }), (2307, HelperMirror { name: "io_check".into(), pops: 0, framed: false, note: "".into() })].into(),
            variables: [(82, ("G0052".into(), "text".into()))].into(),
            run_ranges: vec![(0, 99)],
            spans: vec![0],
            paragraph: 0,
            body_start: 0,
            body_end: 29,
            param_temps: [(256, "A0".into())].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(0,(29,[s21:  WriteLn(G0052, A0);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[(256,s2:A0)],[],[],[],[],true)",
    );
}

#[test]
fn word_const_spells_longint_half() {
    replay(0, r#"
256	c70684000100	mov	word ptr [0x84], 1	false	-	-	460
"#,
        SpanCtx {
            variables: [(132, ("G0084".into(), "longint".into()))].into(),
            spans: vec![256],
            paragraph: -1,
            body_start: 256,
            body_end: 259,
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(256,(262,[s19:  Word(G0084) := 1;]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn param_cond_spells_boolean_param() {
    replay(0, r#"
256	807e0400	cmp	byte ptr [bp + 4], 0	false	-	-	105
260	7403	je	0x109	false	265	-	260
262	b80100	mov	ax, 1	false	-	-	460
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 265,
            params: [(256, vec![ParamSlotMirror { offset: 4, size: 2, is_var: false, typename: "Boolean".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 4, size: 2, is_var: false, typename: "Boolean".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(265,s12:  if A0 then,262))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
256	807e0400	cmp	byte ptr [bp + 4], 0	false	-	-	105
260	7503	jne	0x109	false	265	-	265
262	b80100	mov	ax, 1	false	-	-	460
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 265,
            params: [(256, vec![ParamSlotMirror { offset: 4, size: 2, is_var: false, typename: "Boolean".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 4, size: 2, is_var: false, typename: "Boolean".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            span_set_memo: Some([256].into()),
            ret_of_memo: Some([(256, 2)].into()),
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(265,s16:  if not A0 then,262))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn param_cond_spells_all_idioms() {
    replay(0, r#"
256	837e0c0a	cmp	word ptr [bp + 12], 10	false	-	-	105
260	751a	jne	0x109	false	265	-	265
262	b80100	mov	ax, 1	false	-	-	460
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 265,
            params: [(256, vec![ParamSlotMirror { offset: 12, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 12, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(265,s17:  if A0 = 10 then,262))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
256	837e0c0a	cmp	word ptr [bp + 12], 10	false	-	-	105
260	741a	je	0x109	false	265	-	260
262	b80100	mov	ax, 1	false	-	-	460
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 265,
            params: [(256, vec![ParamSlotMirror { offset: 12, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 12, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(265,s18:  if A0 <> 10 then,262))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(2, r#"
256	837e0c0a	cmp	word ptr [bp + 12], 10	false	-	-	105
260	761a	jbe	0x109	false	265	-	256
262	b80100	mov	ax, 1	false	-	-	460
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 265,
            params: [(256, vec![ParamSlotMirror { offset: 12, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 12, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(265,s17:  if A0 > 10 then,262))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(3, r#"
256	837e0c0a	cmp	word ptr [bp + 12], 10	false	-	-	105
260	7f1a	jg	0x109	false	265	-	262
262	b80100	mov	ax, 1	false	-	-	460
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 265,
            params: [(256, vec![ParamSlotMirror { offset: 12, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 12, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(265,s27:  if Integer(A0) <= 10 then,262))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(4, r#"
256	807e0878	cmp	byte ptr [bp + 8], 0x78	false	-	-	105
260	751a	jne	0x109	false	265	-	265
262	b80100	mov	ax, 1	false	-	-	460
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 265,
            params: [(256, vec![ParamSlotMirror { offset: 8, size: 2, is_var: false, typename: "Char".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 8, size: 2, is_var: false, typename: "Char".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(265,s18:  if A0 = 'x' then,262))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(5, r#"
256	807e086d	cmp	byte ptr [bp + 8], 0x6d	false	-	-	105
260	761a	jbe	0x109	false	265	-	256
262	b80100	mov	ax, 1	false	-	-	460
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 265,
            params: [(256, vec![ParamSlotMirror { offset: 8, size: 2, is_var: false, typename: "Char".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 8, size: 2, is_var: false, typename: "Char".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(265,s18:  if A0 > 'm' then,262))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(6, r#"
256	837e08fe	cmp	word ptr [bp + 8], -2	false	-	-	105
260	751a	jne	0x109	false	265	-	265
262	b80100	mov	ax, 1	false	-	-	460
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 265,
            params: [(256, vec![ParamSlotMirror { offset: 8, size: 2, is_var: false, typename: "Integer".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 8, size: 2, is_var: false, typename: "Integer".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(265,s17:  if A0 = -2 then,262))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(7, r#"
256	817e0838ff	cmp	word ptr [bp + 8], 0xff38	false	-	-	105
260	7f1a	jg	0x109	false	265	-	262
262	b80100	mov	ax, 1	false	-	-	460
"#,
        SpanCtx {
            spans: vec![256],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 256,
            body_end: 265,
            params: [(256, vec![ParamSlotMirror { offset: 8, size: 2, is_var: false, typename: "Integer".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 8, size: 2, is_var: false, typename: "Integer".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[(256,(265,s20:  if A0 <= -200 then,262))],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn param_call_renders_pushed_literal() {
    replay(0, r#"
512	b80500	mov	ax, 5	false	-	-	460
515	50	push	ax	false	-	-	609
516	e80000	call	0x100	false	256	-	62
"#,
        SpanCtx {
            spans: vec![256, 512],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 512,
            body_end: 519,
            params: [(256, vec![ParamSlotMirror { offset: 4, size: 2, is_var: false, typename: "Integer".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 4, size: 2, is_var: false, typename: "Integer".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(512,(519,[s11:  P0100(5);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn param_call_renders_caller_locals() {
    replay(0, r#"
512	8dbefafb	lea	di, [bp - 0x406]	false	-	-	332
516	16	push	ss	false	-	-	609
517	57	push	di	false	-	-	609
518	b80100	mov	ax, 1	false	-	-	460
521	50	push	ax	false	-	-	609
522	b002	mov	al, 2	false	-	-	460
524	50	push	ax	false	-	-	609
525	8dbefafb	lea	di, [bp - 0x406]	false	-	-	332
529	16	push	ss	false	-	-	609
530	57	push	di	false	-	-	609
531	0e	push	cs	false	-	-	609
532	e80000	call	0x100	false	256	-	62
"#,
        SpanCtx {
            spans: vec![256, 512],
            entries: [(-1, [(256, "P0100".into())].into())].into(),
            own_entries: [(-1, [(256, "P0100".into())].into())].into(),
            paragraph: -1,
            body_start: 512,
            body_end: 535,
            params: [(256, vec![ParamSlotMirror { offset: 14, size: 4, is_var: false, typename: "string".into(), capacity: None, is_link: false, is_result: false }, ParamSlotMirror { offset: 12, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }, ParamSlotMirror { offset: 10, size: 2, is_var: false, typename: "Byte".into(), capacity: None, is_link: false, is_result: false }, ParamSlotMirror { offset: 6, size: 4, is_var: true, typename: "string".into(), capacity: None, is_link: false, is_result: false }])].into(),
            slots: vec![ParamSlotMirror { offset: 14, size: 4, is_var: false, typename: "string".into(), capacity: None, is_link: false, is_result: false }, ParamSlotMirror { offset: 12, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }, ParamSlotMirror { offset: 10, size: 2, is_var: false, typename: "Byte".into(), capacity: None, is_link: false, is_result: false }, ParamSlotMirror { offset: 6, size: 4, is_var: true, typename: "string".into(), capacity: None, is_link: false, is_result: false }],
            frame_locals: [(1030, ("L406".into(), "string".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(512,(535,[s26:  P0100(L406, 1, 2, L406);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn alloc_rows_render_pointer_table() {
    replay(0, r#"
256	b80400	mov	ax, 4	false	-	-	460
259	50	push	ax	false	-	-	609
260	9a8a02ae1b	lcall	x	true	-	7086:650	170
265	8b3e0030	mov	di, word ptr [0x3000]	false	-	-	460
269	d1e7	shl	di, 1	false	-	-	683
271	89854830	mov	word ptr [di + 0x3048], ax	false	-	-	460
275	89954a30	mov	word ptr [di + 0x304A], dx	false	-	-	460
"#,
        SpanCtx {
            helpers: [(650, HelperMirror { name: "getmem".into(), pops: 2, framed: true, note: "".into() }), (671, HelperMirror { name: "freemem".into(), pops: 6, framed: true, note: "".into() })].into(),
            variables: [(12288, ("L2".into(), "word".into())), (12360, ("G3048".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 544,
            table_layouts: [(12360, (4, 2, "pointer".into(), None))].into(),
            pointer_layouts: [(12360, [(0, ("word".into(), None)), (2, ("word".into(), None))].into())].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(256,(279,[s17:  New(G3048[L2]);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
512	8b3e0030	mov	di, word ptr [0x3000]	false	-	-	460
516	d1e7	shl	di, 1	false	-	-	683
518	ffb54a30	push	word ptr [di + 0x304A]	false	-	-	609
522	ffb54830	push	word ptr [di + 0x3048]	false	-	-	609
526	b80400	mov	ax, 4	false	-	-	460
529	50	push	ax	false	-	-	609
530	9a9f02ae1b	lcall	x	true	-	7086:671	170
"#,
        SpanCtx {
            helpers: [(650, HelperMirror { name: "getmem".into(), pops: 2, framed: true, note: "".into() }), (671, HelperMirror { name: "freemem".into(), pops: 6, framed: true, note: "".into() })].into(),
            variables: [(12288, ("L2".into(), "word".into())), (12360, ("G3048".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 544,
            table_layouts: [(12360, (4, 2, "pointer".into(), None))].into(),
            pointer_layouts: [(12360, [(0, ("word".into(), None)), (2, ("word".into(), None))].into())].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            span_set_memo: Some([256].into()),
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(512,(535,[s21:  Dispose(G3048[L2]);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(2, r#"
256	b80400	mov	ax, 4	false	-	-	460
259	50	push	ax	false	-	-	609
260	9a8a02ae1b	lcall	x	true	-	7086:650	170
265	8b3e0030	mov	di, word ptr [0x3000]	false	-	-	460
269	d1e7	shl	di, 1	false	-	-	683
271	89854830	mov	word ptr [di + 0x3048], ax	false	-	-	460
275	89954a30	mov	word ptr [di + 0x304A], dx	false	-	-	460
"#,
        SpanCtx {
            helpers: [(650, HelperMirror { name: "getmem".into(), pops: 2, framed: true, note: "".into() }), (671, HelperMirror { name: "freemem".into(), pops: 6, framed: true, note: "".into() })].into(),
            variables: [(12288, ("L2".into(), "word".into())), (12360, ("G3048".into(), "table".into()))].into(),
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 544,
            table_layouts: [(12360, (4, 2, "pointer".into(), None))].into(),
            pointer_layouts: [(12360, [(0, ("word".into(), None))].into())].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn eof_goto_row_renders_frame_text() {
    replay(0, r#"
18809	8dbe00fd	lea	di, [bp - 0x300]	false	-	-	332
18813	16	push	ss	false	-	-	609
18814	57	push	di	false	-	-	609
18815	9a2f0aae1b	lcall	x	true	-	7086:2607	170
18820	9af404ae1b	lcall	x	true	-	7086:1268	170
18825	08c0	or	al, al	false	-	-	512
18827	7403	je	0x4990	false	18832	-	260
18829	e9c500	jmp	0x4a55	false	19029	-	172
18832	b80000	mov	ax, 0	false	-	-	460
19029	b80000	mov	ax, 0	false	-	-	460
"#,
        SpanCtx {
            helpers: [(2607, HelperMirror { name: "eof".into(), pops: 4, framed: true, note: "".into() }), (1268, HelperMirror { name: "io_check".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![18809],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 18809,
            body_end: 19032,
            frame_locals: [(768, ("L768".into(), "text".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[(18809,(19029,s31:  if Eof(L768) then goto L4A55;,18832))],[],[],[19029],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
18809	8dbe00fd	lea	di, [bp - 0x300]	false	-	-	332
18813	16	push	ss	false	-	-	609
18814	57	push	di	false	-	-	609
18815	9a2f0aae1b	lcall	x	true	-	7086:2607	170
18820	9af404ae1b	lcall	x	true	-	7086:1268	170
18825	08c0	or	al, al	false	-	-	512
18827	7403	je	0x4990	false	18832	-	260
18829	e9c500	jmp	0x4a55	false	19029	-	172
18832	b80000	mov	ax, 0	false	-	-	460
19029	b80000	mov	ax, 0	false	-	-	460
"#,
        SpanCtx {
            helpers: [(2607, HelperMirror { name: "eof".into(), pops: 4, framed: true, note: "".into() }), (1268, HelperMirror { name: "io_check".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![18809],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 18809,
            body_end: 19032,
            frame_locals: [(768, ("L768".into(), "string".into()))].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn real_trunc_row_renders_var_param_store() {
    replay(0, r#"
7423	8b465e	mov	ax, word ptr [bp + 0x5e]	false	-	-	460
7426	99	cdq		false	-	-	64
7427	9aa310ae1b	lcall	x	true	-	7086:4259	170
7432	b98200	mov	cx, 0x82	false	-	-	460
7435	31f6	xor	si, si	false	-	-	1503
7437	31ff	xor	di, di	false	-	-	1503
7439	9a9510ae1b	lcall	x	true	-	7086:4245	170
7444	9aa710ae1b	lcall	x	true	-	7086:4263	170
7449	c47e36	les	di, ptr [bp + 0x36]	false	-	-	334
7452	268905	mov	word ptr es:[di], ax	false	-	-	460
"#,
        SpanCtx {
            helpers: [(4259, HelperMirror { name: "int_to_real".into(), pops: 0, framed: false, note: "".into() }), (4245, HelperMirror { name: "real_div".into(), pops: 0, framed: false, note: "".into() }), (4263, HelperMirror { name: "real_trunc".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![7423],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 7423,
            body_end: 7472,
            slots: vec![ParamSlotMirror { offset: 54, size: 4, is_var: true, typename: "Word".into(), capacity: None, is_link: false, is_result: false }, ParamSlotMirror { offset: 94, size: 2, is_var: false, typename: "Word".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(7423,(7455,[s33:  A0 := Trunc(Integer(A1) / 2.0);]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
    replay(1, r#"
7423	8b465e	mov	ax, word ptr [bp + 0x5e]	false	-	-	460
7426	99	cdq		false	-	-	64
7427	9aa310ae1b	lcall	x	true	-	7086:4259	170
7432	b98200	mov	cx, 0x82	false	-	-	460
7435	31f6	xor	si, si	false	-	-	1503
7437	31ff	xor	di, di	false	-	-	1503
7439	9a9510ae1b	lcall	x	true	-	7086:4245	170
7444	9aa710ae1b	lcall	x	true	-	7086:4263	170
7449	c47e36	les	di, ptr [bp + 0x36]	false	-	-	334
7452	268905	mov	word ptr es:[di], ax	false	-	-	460
"#,
        SpanCtx {
            helpers: [(4259, HelperMirror { name: "int_to_real".into(), pops: 0, framed: false, note: "".into() }), (4245, HelperMirror { name: "real_div".into(), pops: 0, framed: false, note: "".into() }), (4263, HelperMirror { name: "real_trunc".into(), pops: 0, framed: false, note: "".into() })].into(),
            spans: vec![7423],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 7423,
            body_end: 7472,
            slots: vec![ParamSlotMirror { offset: 54, size: 4, is_var: true, typename: "Word".into(), capacity: None, is_link: false, is_result: false }, ParamSlotMirror { offset: 94, size: 6, is_var: false, typename: "Real".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn indexed_ptr_store_uses_table_counter() {
    replay(0, r#"
764	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
767	d1e7	shl	di, 1	false	-	-	683
769	d1e7	shl	di, 1	false	-	-	683
771	c4bd4830	les	di, ptr [di + 0x3048]	false	-	-	334
775	26c6450900	mov	byte ptr es:[di + 9], 0	false	-	-	460
"#,
        SpanCtx {
            variables: [(12360, ("G3048".into(), "table".into()))].into(),
            spans: vec![764],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 764,
            body_end: 800,
            frame_locals: [(2, ("L2".into(), "word".into()))].into(),
            table_layouts: [(12360, (101, 4, "pointer".into(), None))].into(),
            pointer_layouts: [(12360, [(0, ("string".into(), Some(255))), (9, ("string".into(), Some(255)))].into())].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(764,(780,[s25:  G3048[L2]^.F0009 := '';]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn indexed_ptr_store_handles_zero_displacement() {
    replay(0, r#"
764	8b7efe	mov	di, word ptr [bp - 2]	false	-	-	460
767	d1e7	shl	di, 1	false	-	-	683
769	d1e7	shl	di, 1	false	-	-	683
771	c4bd4830	les	di, ptr [di + 0x3048]	false	-	-	334
775	26c60500	mov	byte ptr es:[di], 0	false	-	-	460
"#,
        SpanCtx {
            variables: [(12360, ("G3048".into(), "table".into()))].into(),
            spans: vec![764],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 764,
            body_end: 800,
            frame_locals: [(2, ("L2".into(), "word".into()))].into(),
            table_layouts: [(12360, (101, 4, "pointer".into(), None))].into(),
            pointer_layouts: [(12360, [(0, ("string".into(), Some(255))), (9, ("string".into(), Some(255)))].into())].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(764,(779,[s25:  G3048[L2]^.F0000 := '';]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn indexed_ptr_store_reads_disp16_frame_counter() {
    assert!(s1a::sweep_table_uses(&instructions(r#"
764	8bbeaefc	mov	di, word ptr [bp - 0x352]	false	-	-	460
768	d1e7	shl	di, 1	false	-	-	683
770	d1e7	shl	di, 1	false	-	-	683
772	c4bd4830	les	di, ptr [di + 0x3048]	false	-	-	334
776	26c6450900	mov	byte ptr es:[di + 9], 0	false	-	-	460
"#), Some("unit".into())).is_empty());
    replay(1, r#"
764	8bbeaefc	mov	di, word ptr [bp - 0x352]	false	-	-	460
768	d1e7	shl	di, 1	false	-	-	683
770	d1e7	shl	di, 1	false	-	-	683
772	c4bd4830	les	di, ptr [di + 0x3048]	false	-	-	334
776	26c6450900	mov	byte ptr es:[di + 9], 0	false	-	-	460
"#,
        SpanCtx {
            variables: [(12360, ("G3048".into(), "table".into()))].into(),
            spans: vec![764],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 764,
            body_end: 800,
            frame_locals: [(850, ("L850".into(), "word".into()))].into(),
            table_layouts: [(12360, (101, 4, "pointer".into(), None))].into(),
            pointer_layouts: [(12360, [(0, ("string".into(), Some(255))), (9, ("string".into(), Some(255)))].into())].into(),
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([(764,(781,[s27:  G3048[L850]^.F0009 := '';]))],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[],[],[],[],[],true)",
    );
}

#[test]
fn param_copy_prologue_drops_for_tpc() {
    replay(0, r#"
256	8cd3	mov	bx, ss	false	-	-	460
258	8ec3	mov	es, bx	false	-	-	460
260	8cdb	mov	bx, ds	false	-	-	460
262	fc	cld		false	-	-	69
263	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
267	c5760e	lds	si, ptr [bp + 0xe]	false	-	-	328
270	ac	lodsb		false	-	-	344
271	aa	stosb		false	-	-	708
272	91	xchg	cx, ax	false	-	-	1493
273	30ed	xor	ch, ch	false	-	-	1503
275	f3a4	rep movsb		false	-	-	485
277	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
281	c5760a	lds	si, ptr [bp + 0xa]	false	-	-	328
284	ac	lodsb		false	-	-	344
285	aa	stosb		false	-	-	708
286	91	xchg	cx, ax	false	-	-	1493
287	30ed	xor	ch, ch	false	-	-	1503
289	f3a4	rep movsb		false	-	-	485
291	8edb	mov	ds, bx	false	-	-	460
293	c3	ret		false	-	-	633
"#,
        SpanCtx {
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 288,
            slots: vec![ParamSlotMirror { offset: 14, size: 2, is_var: false, typename: "string".into(), capacity: None, is_link: false, is_result: false }, ParamSlotMirror { offset: 10, size: 2, is_var: false, typename: "string".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[0,1,10,11,12,13,14,15,16,17,18,2,3,4,5,6,7,8,9],[],[],[])",
        "([0],[(256,s2:A0),(512,s2:A1)],[],[],[],[],true)",
    );
}

#[test]
fn param_copy_outside_body_stays_bytes() {
    replay(0, r#"
256	8cd3	mov	bx, ss	false	-	-	460
258	8ec3	mov	es, bx	false	-	-	460
260	8cdb	mov	bx, ds	false	-	-	460
262	fc	cld		false	-	-	69
263	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
267	c5760e	lds	si, ptr [bp + 0xe]	false	-	-	328
270	ac	lodsb		false	-	-	344
271	aa	stosb		false	-	-	708
272	91	xchg	cx, ax	false	-	-	1493
273	30ed	xor	ch, ch	false	-	-	1503
275	f3a4	rep movsb		false	-	-	485
277	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
281	c5760a	lds	si, ptr [bp + 0xa]	false	-	-	328
284	ac	lodsb		false	-	-	344
285	aa	stosb		false	-	-	708
286	91	xchg	cx, ax	false	-	-	1493
287	30ed	xor	ch, ch	false	-	-	1503
289	f3a4	rep movsb		false	-	-	485
291	8edb	mov	ds, bx	false	-	-	460
293	c3	ret		false	-	-	633
"#,
        SpanCtx {
            spans: vec![263],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 263,
            body_end: 288,
            slots: vec![ParamSlotMirror { offset: 14, size: 2, is_var: false, typename: "string".into(), capacity: None, is_link: false, is_result: false }, ParamSlotMirror { offset: 10, size: 2, is_var: false, typename: "string".into(), capacity: None, is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            frame_ws: vec![0],
            sub_sp: 0,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[],[],[],[])",
        "([0],[(256,s2:A0),(512,s2:A1)],[],[],[],[],true)",
    );
}

#[test]
fn param_copy_capped_word_drops() {
    replay(0, r#"
256	8cd3	mov	bx, ss	false	-	-	460
258	8ec3	mov	es, bx	false	-	-	460
260	8cdb	mov	bx, ds	false	-	-	460
262	fc	cld		false	-	-	69
263	8d7ef4	lea	di, [bp - 0xc]	false	-	-	332
266	c57606	lds	si, ptr [bp + 6]	false	-	-	328
269	ac	lodsb		false	-	-	344
270	3c08	cmp	al, 8	false	-	-	105
272	7202	jb	0x114	false	-	-	257
274	b008	mov	al, 8	false	-	-	460
276	aa	stosb		false	-	-	708
277	91	xchg	cx, ax	false	-	-	1493
278	30ed	xor	ch, ch	false	-	-	1503
280	f3a4	rep movsb		false	-	-	485
282	8edb	mov	ds, bx	false	-	-	460
284	c3	ret		false	-	-	633
"#,
        SpanCtx {
            spans: vec![256],
            system_seg: Some(7086),
            paragraph: -1,
            body_start: 256,
            body_end: 284,
            slots: vec![ParamSlotMirror { offset: 6, size: 4, is_var: false, typename: "string".into(), capacity: Some(8), is_link: false, is_result: false }],
            allow_for: true,
            allow_temps: true,
            funct: Some("Word".into()),
            frame_ws: vec![0],
            sub_sp: 6902,
            io_bare: false,
            rtl_safe: true,
            ..Default::default()
        }, [1698, 1954].into(), false,
        "([],[],[],[],[],[],[],[],[],[0,1,10,11,12,13,14,2,3,4,5,6,7,8,9],[],[],[])",
        "([0],[(12,s2:A0)],[],[],[],[],true)",
    );
}
