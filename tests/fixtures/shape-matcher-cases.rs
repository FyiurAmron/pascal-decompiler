// Synthetic matcher inputs and expectations of the shape tests.

#[test]
fn les_ptr_load_shapes() {
    check(0, s1a::les_ptr_load(&instructions(r#"
0	c43e5000	les	di, [0x50]	false	-	-	334
"#), 0), "(80,0,false,4)");
    check(1, s1a::les_ptr_load(&instructions(r#"
0	c43e5000	les	di, [0x50]	false	-	-	334
4	81c70100	add	di, 1	false	-	-	8
"#), 0), "(80,1,false,8)");
    check(2, s1a::les_ptr_load(&instructions(r#"
0	c4bd5000	les	di, [di + 0x50]	false	-	-	334
"#), 0), "(80,0,true,4)");
    check(3, s1a::les_ptr_load(&instructions(r#"
0	c4bd5000	les	di, [di + 0x50]	false	-	-	334
4	81c70100	add	di, 1	false	-	-	8
"#), 0), "(80,1,true,8)");
    check(4, s1a::les_ptr_load(&instructions(r#"
0	c41e5000	les	si, [0x50]	false	-	-	334
"#), 0), "null");
    check(5, s1a::les_ptr_load(&instructions(r#"
0	c43e5000	les	di, [0x50]	true	-	-	334
"#), 0), "null");
    check(6, s1a::les_ptr_load(&instructions(r#"
0	c43e5000	les	di, [0x50]	false	-	-	334
"#), 1), "null");
}

#[test]
fn ptr_str_source_and_store_shapes() {
    check(0, s1a::ptr_str_source(&instructions(r#"
0	c43e5000	les	di, [0x50]	false	-	-	334
4	06	push	es	false	-	-	609
5	57	push	di	false	-	-	609
6	bf5400	mov	di, 0x54	false	-	-	460
9	1e	push	ds	false	-	-	609
10	57	push	di	false	-	-	609
11	b8ff00	mov	ax, 0xff	false	-	-	460
14	50	push	ax	false	-	-	609
15	9a16070700	lcall	7, 0x716	true	-	7:1814	170
"#), 0, &[(1814, "str_insert".into())].into()), "(80,84,255,20)");
    check(1, s1a::ptr_str_source(&instructions(r#"
0	c43e5000	les	di, [0x50]	false	-	-	334
4	06	push	es	false	-	-	609
5	57	push	di	false	-	-	609
6	bf5400	mov	di, 0x54	false	-	-	460
9	1e	push	ds	false	-	-	609
10	57	push	di	false	-	-	609
11	b8ff00	mov	ax, 0xff	false	-	-	460
14	50	push	ax	false	-	-	609
15	9a16070700	lcall	7, 0x716	true	-	7:1814	170
"#), 1, &[(1814, "str_insert".into())].into()), "null");
    check(2, s1a::ptr_byte_store(&instructions(r#"
0	c43e5000	les	di, [0x50]	false	-	-	334
4	26c6450900	mov	byte ptr es:[di + 9], 0	false	-	-	460
"#), 0), "(80,0,9,0,9)");
    check(3, s1a::ptr_byte_store(&instructions(r#"
0	c43e5000	les	di, [0x50]	false	-	-	334
4	26c6450900	mov	byte ptr es:[di + 9], 0	false	-	-	460
"#), 1), "null");
    check(4, s1a::ptr_byte_store(&instructions(r#"
0	8b3e5000	mov	ax, [0x50]	false	-	-	460
4	26c6450900	mov	byte ptr es:[di + 9], 0	false	-	-	460
"#), 0), "null");
}

#[test]
fn local_cmp_cond_frame_shapes() {
    check(0, s1a::local_cmp_cond(&instructions(r#"
0	837efe64	cmp	word ptr [bp - 2], 0x64	false	-	-	105
4	75c0	jne	0x2e1	false	737	-	265
"#), 0), "(s3:mem,2,100,true,1,s3:jne,737,6)");
    check(1, s1a::if_cond_text(("mem".into(), 2, 100, true, 1, "jne".into(), 737, 6), &[(2, ("L2".into(), "word".into()))].into(), ""), "s8:L2 = 100");
    check(2, s1a::local_cmp_cond(&instructions(r#"
0	807ef70a	cmp	byte ptr [bp - 9], 0xa	false	-	-	105
4	75d3	jne	0x2f3	false	755	-	265
"#), 0), "(s3:mem,9,10,true,0,s3:jne,755,6)");
    check(3, s1a::if_cond_text(("mem".into(), 9, 10, true, 0, "jne".into(), 755, 6), &[(9, ("L9".into(), "byte".into()))].into(), ""), "s7:L9 = 10");
    check(4, s1a::local_cmp_cond(&instructions(r#"
0	81bee8ffe800	cmp	word ptr [bp - 0x18], 0xe8	false	-	-	105
6	7e03	jle	0x61	false	97	-	263
"#), 0), "(s3:mem,24,232,true,2,s3:jle,97,8)");
    check(5, s1a::local_cmp_cond(&instructions(r#"
0	837e0601	cmp	word ptr [bp + 6], 1	false	-	-	105
4	7502	jne	0x8	false	8	-	265
"#), 0), "null");
    check(6, s1a::local_cmp_cond(&instructions(r#"
0	837efe64	cmp	word ptr [bp - 2], 0x64	true	-	-	105
4	75c0	jne	0x2e1	false	737	-	265
"#), 0), "null");
    check(7, s1a::local_cmp_cond(&instructions(r#"
0	837efe64	cmp	word ptr [bp - 2], 0x64	false	-	-	105
4	75c0	jne	0x2e1	false	737	-	265
"#), 1), "null");
}

#[test]
fn lea_str_assign_far_param_arm() {
    check(0, m1::str_chain_arm(&instructions(r#"
6	c47e06	les	di, ptr [bp + 6]	false	-	-	334
9	06	push	es	false	-	-	609
10	57	push	di	false	-	-	609
"#), 0), "(s3:ptr,6,5)");
    check(1, lea_assignment(&instructions(r#"
0	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	c47e06	les	di, ptr [bp + 6]	false	-	-	334
9	06	push	es	false	-	-	609
10	57	push	di	false	-	-	609
11	b8ff00	mov	ax, 0xff	false	-	-	460
14	50	push	ax	false	-	-	609
15	9a840aae1b	lcall	x	true	-	7086:2692	170
"#), 0, &[(2692, "str_insert".into())].into()), "(s3:lea,512,s3:ptr,6,255,20)");
    check(2, lea_assignment(&instructions(r#"
6	c47e06	les	di, ptr [bp + 6]	false	-	-	334
9	06	push	es	false	-	-	609
10	57	push	di	false	-	-	609
0	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
11	b8ff00	mov	ax, 0xff	false	-	-	460
14	50	push	ax	false	-	-	609
15	9a840aae1b	lcall	x	true	-	7086:2692	170
"#), 0, &[(2692, "str_insert".into())].into()), "(s3:ptr,6,s3:lea,512,255,20)");
}

#[test]
fn str_num_call_shapes() {
    check(0, string_number(&instructions(r#"
0	ff365201	push	word ptr [0x152]	false	-	-	609
4	ff365001	push	word ptr [0x150]	false	-	-	609
8	31c0	xor	ax, ax	false	-	-	1503
10	50	push	ax	false	-	-	609
11	bf5000	mov	di, 0x50	false	-	-	460
14	1e	push	ds	false	-	-	609
15	57	push	di	false	-	-	609
16	b8ff00	mov	ax, 0xff	false	-	-	460
19	50	push	ax	false	-	-	609
99	9a63060500	lcall	x	true	-	6:1635	170
"#), 0, &[(1635, "str_of_long".into())].into()), "((s4:long,338,336),(s3:mov,80),255,25)");
    check(1, string_number(&instructions(r#"
0	ff365201	push	word ptr [0x152]	false	-	-	609
4	ff365001	push	word ptr [0x150]	false	-	-	609
8	31c0	xor	ax, ax	false	-	-	1503
10	50	push	ax	false	-	-	609
11	bf5000	mov	di, 0x50	false	-	-	460
14	1e	push	ds	false	-	-	609
15	57	push	di	false	-	-	609
16	b8ff00	mov	ax, 0xff	false	-	-	460
19	50	push	ax	false	-	-	609
99	9a63060500	lcall	x	true	-	6:1635	170
"#), 0, &[(1635, "str_copy".into())].into()), "null");
    check(2, string_number(&instructions(r#"
0	8a86fffd	mov	al, byte ptr [bp - 0x201]	false	-	-	460
4	30e4	xor	ah, ah	false	-	-	1503
6	31d2	xor	dx, dx	false	-	-	1503
8	52	push	dx	false	-	-	609
9	50	push	ax	false	-	-	609
10	31c0	xor	ax, ax	false	-	-	1503
12	50	push	ax	false	-	-	609
13	8dbef2fb	lea	di, [bp - 0x40e]	false	-	-	332
17	16	push	ss	false	-	-	609
18	57	push	di	false	-	-	609
19	b8ff00	mov	ax, 0xff	false	-	-	460
22	50	push	ax	false	-	-	609
99	9a63060500	lcall	x	true	-	6:1635	170
"#), 0, &[(1635, "str_of_long".into())].into()), "((s3:mem,false,s5:local,513,1),(s3:lea,1038),255,28)");
    check(3, string_number(&instructions(r#"
4	30e4	xor	ah, ah	false	-	-	1503
6	31d2	xor	dx, dx	false	-	-	1503
8	52	push	dx	false	-	-	609
9	50	push	ax	false	-	-	609
10	31c0	xor	ax, ax	false	-	-	1503
12	50	push	ax	false	-	-	609
13	8dbef2fb	lea	di, [bp - 0x40e]	false	-	-	332
17	16	push	ss	false	-	-	609
18	57	push	di	false	-	-	609
19	b8ff00	mov	ax, 0xff	false	-	-	460
22	50	push	ax	false	-	-	609
99	9a63060500	lcall	x	true	-	6:1635	170
"#), 0, &[(1635, "str_of_long".into())].into()), "null");
    check(4, string_number(&instructions(r#"
0	8a4604	mov	al, byte ptr [bp + 4]	false	-	-	460
4	30e4	xor	ah, ah	false	-	-	1503
6	31d2	xor	dx, dx	false	-	-	1503
8	52	push	dx	false	-	-	609
9	50	push	ax	false	-	-	609
10	31c0	xor	ax, ax	false	-	-	1503
12	50	push	ax	false	-	-	609
13	8dbef2fb	lea	di, [bp - 0x40e]	false	-	-	332
17	16	push	ss	false	-	-	609
18	57	push	di	false	-	-	609
19	b8ff00	mov	ax, 0xff	false	-	-	460
22	50	push	ax	false	-	-	609
99	9a63060500	lcall	x	true	-	6:1635	170
"#), 0, &[(1635, "str_of_long".into())].into()), "((s3:mem,false,s5:param,4,1),(s3:lea,1038),255,27)");
    check(5, string_number(&instructions(r#"
0	8b4608	mov	ax, word ptr [bp + 8]	false	-	-	460
3	31d2	xor	dx, dx	false	-	-	1503
5	52	push	dx	false	-	-	609
6	50	push	ax	false	-	-	609
8	31c0	xor	ax, ax	false	-	-	1503
10	50	push	ax	false	-	-	609
11	bf5000	mov	di, 0x50	false	-	-	460
14	1e	push	ds	false	-	-	609
15	57	push	di	false	-	-	609
16	b8ff00	mov	ax, 0xff	false	-	-	460
19	50	push	ax	false	-	-	609
99	9a63060500	lcall	x	true	-	6:1635	170
"#), 0, &[(1635, "str_of_long".into())].into()), "((s3:mem,false,s5:param,8,2),(s3:mov,80),255,24)");
    check(6, string_number(&instructions(r#"
0	a15c00	mov	ax, word ptr [0x5c]	false	-	-	460
3	99	cdq		false	-	-	64
4	52	push	dx	false	-	-	609
5	50	push	ax	false	-	-	609
8	31c0	xor	ax, ax	false	-	-	1503
10	50	push	ax	false	-	-	609
11	bf5000	mov	di, 0x50	false	-	-	460
14	1e	push	ds	false	-	-	609
15	57	push	di	false	-	-	609
16	b8ff00	mov	ax, 0xff	false	-	-	460
19	50	push	ax	false	-	-	609
99	9a63060500	lcall	x	true	-	6:1635	170
"#), 0, &[(1635, "str_of_long".into())].into()), "((s3:mem,true,s6:global,92,2),(s3:mov,80),255,23)");
}

#[test]
fn str_num_call_indexed_table_element() {
    check(0, string_number(&instructions(r#"
0	8b7eb0	mov	di, word ptr [bp - 0x50]	false	-	-	460
3	d1e7	shl	di, 1	false	-	-	683
5	8b85823f	mov	ax, word ptr [di + 0x3f82]	false	-	-	460
9	99	cdq		false	-	-	64
10	52	push	dx	false	-	-	609
11	50	push	ax	false	-	-	609
12	31c0	xor	ax, ax	false	-	-	1503
14	50	push	ax	false	-	-	609
15	8d7ef6	lea	di, [bp - 0x0a]	false	-	-	332
18	16	push	ss	false	-	-	609
19	57	push	di	false	-	-	609
20	b80800	mov	ax, 8	false	-	-	460
23	50	push	ax	false	-	-	609
99	9a63060500	lcall	x	true	-	6:1635	170
"#), 0, &[(1635, "str_of_long".into())].into()), "((s7:indexed,true,16258,80),(s3:lea,10),8,29)");
    check(1, string_number(&instructions(r#"
0	8b7eb0	mov	di, word ptr [bp - 0x50]	false	-	-	460
3	d1e7	shl	di, 1	false	-	-	683
5	8b85823f	mov	ax, word ptr [di + 0x3f82]	false	-	-	460
9	31d2	xor	dx, dx	false	-	-	1503
10	52	push	dx	false	-	-	609
11	50	push	ax	false	-	-	609
12	31c0	xor	ax, ax	false	-	-	1503
14	50	push	ax	false	-	-	609
15	8d7ef6	lea	di, [bp - 0x0a]	false	-	-	332
18	16	push	ss	false	-	-	609
19	57	push	di	false	-	-	609
20	b80800	mov	ax, 8	false	-	-	460
23	50	push	ax	false	-	-	609
99	9a63060500	lcall	x	true	-	6:1635	170
"#), 0, &[(1635, "str_of_long".into())].into()), "((s8:recfield,false,(s6:ifield,(s7:counter,s5:local,80,0),2,16258,2)),(s3:lea,10),8,30)");
}

#[test]
fn text_file_arm_frame_reads() {
    check(0, s1a::readln_call(&instructions(r#"
0	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
5	16	push	ss	false	-	-	609
6	57	push	di	false	-	-	609
7	bf202b	mov	di, 0x2b20	false	-	-	460
10	1e	push	ds	false	-	-	609
11	57	push	di	false	-	-	609
12	b8ff00	mov	ax, 0xff	false	-	-	460
15	50	push	ax	false	-	-	609
0	9a35060500	lcall	x	true	-	5:1589	170
0	9a9d050500	lcall	x	true	-	5:1437	170
0	9a91020500	lcall	x	true	-	5:657	170
"#), 0, &[(1589, "text_read_str".into()), (1437, "text_readln".into()), (1534, "text_write_close".into()), (657, "io_check".into()), (2448, "text_read_int".into())].into()), "(-512,11040,255,30)");
    check(1, s1a::read_str_call(&instructions(r#"
0	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
5	16	push	ss	false	-	-	609
6	57	push	di	false	-	-	609
7	bf202b	mov	di, 0x2b20	false	-	-	460
10	1e	push	ds	false	-	-	609
11	57	push	di	false	-	-	609
12	b8ff00	mov	ax, 0xff	false	-	-	460
15	50	push	ax	false	-	-	609
0	9a35060500	lcall	x	true	-	5:1589	170
0	9afe050500	lcall	x	true	-	5:1534	170
0	9a91020500	lcall	x	true	-	5:657	170
"#), 0, &[(1589, "text_read_str".into()), (1437, "text_readln".into()), (1534, "text_write_close".into()), (657, "io_check".into()), (2448, "text_read_int".into())].into()), "(-512,11040,255,30)");
    check(2, s1a::read_int_call(&instructions(r#"
0	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
5	16	push	ss	false	-	-	609
6	57	push	di	false	-	-	609
0	9a90090500	lcall	x	true	-	5:2448	170
7	a38458	mov	word ptr [0x5884], ax	false	-	-	460
0	9a9d050500	lcall	x	true	-	5:1437	170
0	9a91020500	lcall	x	true	-	5:657	170
"#), 0, &[(1589, "text_read_str".into()), (1437, "text_readln".into()), (1534, "text_write_close".into()), (657, "io_check".into()), (2448, "text_read_int".into())].into()), "(-512,(s4:word,22660),true,24)");
    check(3, s1a::readln_local_call(&instructions(r#"
0	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
5	16	push	ss	false	-	-	609
6	57	push	di	false	-	-	609
7	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
12	16	push	ss	false	-	-	609
13	57	push	di	false	-	-	609
14	b85000	mov	ax, 0x50	false	-	-	460
17	50	push	ax	false	-	-	609
0	9a35060500	lcall	x	true	-	5:1589	170
0	9a9d050500	lcall	x	true	-	5:1437	170
0	9a91020500	lcall	x	true	-	5:657	170
"#), 0, &[(1589, "text_read_str".into()), (1437, "text_readln".into()), (1534, "text_write_close".into()), (657, "io_check".into()), (2448, "text_read_int".into())].into()), "(-512,256,80,31)");
    check(4, s1a::read_str_local_call(&instructions(r#"
0	8dbe00fe	lea	di, [bp - 0x200]	false	-	-	332
5	16	push	ss	false	-	-	609
6	57	push	di	false	-	-	609
7	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
12	16	push	ss	false	-	-	609
13	57	push	di	false	-	-	609
14	b85000	mov	ax, 0x50	false	-	-	460
17	50	push	ax	false	-	-	609
0	9a35060500	lcall	x	true	-	5:1589	170
0	9afe050500	lcall	x	true	-	5:1534	170
0	9a91020500	lcall	x	true	-	5:657	170
"#), 0, &[(1589, "text_read_str".into()), (1437, "text_readln".into()), (1534, "text_write_close".into()), (657, "io_check".into()), (2448, "text_read_int".into())].into()), "(-512,256,80,31)");
}

#[test]
fn read_char_call_shapes() {
    check(0, s1a::read_char_call(&instructions(r#"
0	bf0259	mov	di, 0x5902	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
0	9a98080500	lcall	x	true	-	5:2200	170
10	8846ff	mov	byte ptr [bp - 1], al	false	-	-	460
0	9a00080500	lcall	x	true	-	5:2048	170
0	9af4040500	lcall	x	true	-	5:1268	170
"#), 0, &[(2200, "text_read_char".into()), (2048, "text_readln".into()), (1260, "text_write_close".into()), (1268, "io_check".into())].into()), "(22786,(s5:frame,1),true,23)");
    check(1, s1a::read_char_call(&instructions(r#"
0	bf0259	mov	di, 0x5902	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
0	9a98080500	lcall	x	true	-	5:2200	170
10	888600fe	mov	byte ptr [bp - 0x200], al	false	-	-	460
0	9aec040500	lcall	x	true	-	5:1260	170
0	9af4040500	lcall	x	true	-	5:1268	170
"#), 0, &[(2200, "text_read_char".into()), (2048, "text_readln".into()), (1260, "text_write_close".into()), (1268, "io_check".into())].into()), "(22786,(s5:frame,512),false,24)");
    check(2, s1a::read_char_call(&instructions(r#"
0	bf0259	mov	di, 0x5902	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
0	9a98080500	lcall	x	true	-	5:2200	170
10	a25201	mov	byte ptr [0x152], al	false	-	-	460
0	9a00080500	lcall	x	true	-	5:2048	170
0	9af4040500	lcall	x	true	-	5:1268	170
"#), 0, &[(2200, "text_read_char".into()), (2048, "text_readln".into()), (1260, "text_write_close".into()), (1268, "io_check".into())].into()), "(22786,(s6:global,338),true,23)");
    check(3, s1a::read_char_call(&instructions(r#"
0	bf0259	mov	di, 0x5902	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
0	9a98080500	lcall	x	true	-	5:2200	170
10	8946ff	mov	word ptr [bp - 1], ax	false	-	-	460
0	9a00080500	lcall	x	true	-	5:2048	170
0	9af4040500	lcall	x	true	-	5:1268	170
"#), 0, &[(2200, "text_read_char".into()), (2048, "text_readln".into()), (1260, "text_write_close".into()), (1268, "io_check".into())].into()), "null");
    check(4, s1a::read_char_call(&instructions(r#"
0	bf0259	mov	di, 0x5902	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
0	9a98080500	lcall	x	true	-	5:2200	170
10	884606	mov	byte ptr [bp + 6], al	false	-	-	460
0	9a00080500	lcall	x	true	-	5:2048	170
0	9af4040500	lcall	x	true	-	5:1268	170
"#), 0, &[(2200, "text_read_char".into()), (2048, "text_readln".into()), (1260, "text_write_close".into()), (1268, "io_check".into())].into()), "null");
}

#[test]
fn case_chain_shapes() {
    check(0, s1a::case_chain(&instructions(r#"
0	3d0100	cmp	ax, 1	false	-	-	105
3	7503	jne	0x8	false	8	-	265
5	90	nop		false	-	-	510
6	eb07	jmp	0xf	false	15	-	172
8	3d0200	cmp	ax, 2	false	-	-	105
11	7502	jne	0xf	false	15	-	265
13	90	nop		false	-	-	510
14	90	nop		false	-	-	510
15	c3	ret		false	-	-	633
"#), 0).map(|(arms, end, otherwise, len)| (Tuple(arms), end, otherwise, len)), "(((1,false,0,5,6,6),(2,false,8,13,15,null)),15,null,15)");
    check(1, s1a::case_chain(&instructions(r#"
0	3d0100	cmp	ax, 1	false	-	-	105
3	7503	jne	0x8	false	8	-	265
5	90	nop		false	-	-	510
6	eb09	jmp	0x11	false	17	-	172
8	3d0200	cmp	ax, 2	false	-	-	105
11	7502	jne	0xf	false	15	-	265
13	eb02	jmp	0x11	false	17	-	172
15	90	nop		false	-	-	510
16	90	nop		false	-	-	510
17	c3	ret		false	-	-	633
"#), 0).map(|(arms, end, otherwise, len)| (Tuple(arms), end, otherwise, len)), "(((1,false,0,5,6,6),(2,false,8,13,13,13)),17,15,17)");
    check(2, s1a::case_chain(&instructions(r#"
0	3d0100	cmp	ax, 1	false	-	-	105
3	7503	jne	0x8	false	8	-	265
5	90	nop		false	-	-	510
6	eb07	jmp	0xf	false	15	-	172
8	3d0100	cmp	ax, 1	false	-	-	105
11	7502	jne	0xf	false	15	-	265
13	90	nop		false	-	-	510
14	90	nop		false	-	-	510
15	c3	ret		false	-	-	633
"#), 0).map(|(arms, end, otherwise, len)| (Tuple(arms), end, otherwise, len)), "null");
    check(3, s1a::case_chain(&instructions(r#"
0	3d0100	cmp	ax, 1	false	-	-	105
3	7503	jne	0x8	false	8	-	265
5	90	nop		false	-	-	510
6	9090	nop		false	-	-	510
8	3d0200	cmp	ax, 2	false	-	-	105
11	7502	jne	0xf	false	15	-	265
13	90	nop		false	-	-	510
14	90	nop		false	-	-	510
15	c3	ret		false	-	-	633
"#), 0).map(|(arms, end, otherwise, len)| (Tuple(arms), end, otherwise, len)), "null");
}

#[test]
fn real_trunc_write_group() {
    check(0, s1a::real_trunc_group(&instructions(r#"
0	a16212	mov	ax, word ptr [0x1262]	false	-	-	460
3	8b166412	mov	dx, word ptr [0x1264]	false	-	-	460
7	9aa310ae1b	lcall	0x1bae, 0x10a3	false	-	7086:4259	170
12	b98800	mov	cx, 0x88	false	-	-	460
15	31f6	xor	si, si	false	-	-	1503
17	bf0034	mov	di, 0x3400	false	-	-	460
20	9a9510ae1b	lcall	0x1bae, 0x1095	false	-	7086:4245	170
25	9aa710ae1b	lcall	0x1bae, 0x10a7	false	-	7086:4263	170
30	52	push	dx	false	-	-	609
31	50	push	ax	false	-	-	609
32	31c0	xor	ax, ax	false	-	-	1503
34	50	push	ax	false	-	-	609
35	9aec09ae1b	lcall	0x1bae, 0x9ec	false	-	7086:2540	170
"#), 0, &[(4259, "int_to_real".into()), (4245, "real_div".into()), (4239, "real_mul".into()), (4263, "real_trunc".into()), (2540, "text_write_long".into()), (2404, "text_write_str".into()), (2112, "text_writeln".into()), (1268, "io_check".into())].into()), "((s9:realtrunc,(s4:long,4706),s1:/,b:880000000034,0),40)");
    check(1, s1a::real_trunc_group(&instructions(r#"
0	a19258	mov	ax, word ptr [0x5892]	false	-	-	460
3	99	cdq		false	-	-	64
4	9aa310ae1b	lcall	0x1bae, 0x10a3	false	-	7086:4259	170
9	b97ccd	mov	cx, 0xcd7c	false	-	-	460
12	becccc	mov	si, 0xcccc	false	-	-	460
15	bfcc4c	mov	di, 0x4ccc	false	-	-	460
18	9a8f10ae1b	lcall	0x1bae, 0x108f	false	-	7086:4239	170
23	9aa710ae1b	lcall	0x1bae, 0x10a7	false	-	7086:4263	170
28	52	push	dx	false	-	-	609
29	50	push	ax	false	-	-	609
30	b80500	mov	ax, 5	false	-	-	460
33	50	push	ax	false	-	-	609
34	9aec09ae1b	lcall	0x1bae, 0x9ec	false	-	7086:2540	170
"#), 0, &[(4259, "int_to_real".into()), (4245, "real_div".into()), (4239, "real_mul".into()), (4263, "real_trunc".into()), (2540, "text_write_long".into()), (2404, "text_write_str".into()), (2112, "text_writeln".into()), (1268, "io_check".into())].into()), "((s9:realtrunc,(s3:int,22674),s1:*,b:7ccdcccccc4c,5),39)");
    check(2, s1a::real_trunc_group(&instructions(r#"
0	8b46fc	mov	ax, word ptr [bp - 4]	false	-	-	460
3	99	cdq		false	-	-	64
4	9aa310ae1b	lcall	0x1bae, 0x10a3	false	-	7086:4259	170
9	b98200	mov	cx, 0x82	false	-	-	460
12	31f6	xor	si, si	false	-	-	1503
14	31ff	xor	di, di	false	-	-	1503
16	9a9510ae1b	lcall	0x1bae, 0x1095	false	-	7086:4245	170
21	9aa710ae1b	lcall	0x1bae, 0x10a7	false	-	7086:4263	170
26	52	push	dx	false	-	-	609
27	50	push	ax	false	-	-	609
28	31c0	xor	ax, ax	false	-	-	1503
30	50	push	ax	false	-	-	609
31	9aec09ae1b	lcall	0x1bae, 0x9ec	false	-	7086:2540	170
"#), 0, &[(4259, "int_to_real".into()), (4245, "real_div".into()), (4239, "real_mul".into()), (4263, "real_trunc".into()), (2540, "text_write_long".into()), (2404, "text_write_str".into()), (2112, "text_writeln".into()), (1268, "io_check".into())].into()), "((s9:realtrunc,(s5:frame,-4),s1:/,b:820000000000,0),36)");
    check(3, s1a::real_trunc_group(&instructions(r#"
0	8b46fc	mov	ax, word ptr [bp - 4]	false	-	-	460
3	99	cdq		false	-	-	64
4	9aa310ae1b	lcall	0x1bae, 0x10a3	false	-	7086:4259	170
9	b98200	mov	cx, 0x82	false	-	-	460
12	31f6	xor	si, si	false	-	-	1503
14	31ff	xor	di, di	false	-	-	1503
16	9a9510ae1b	lcall	0x1bae, 0x1095	false	-	7086:4245	170
21	9aa710ae1b	lcall	0x1bae, 0x10a7	false	-	7086:4263	170
26	52	push	dx	false	-	-	609
27	50	push	ax	false	-	-	609
28	31c0	xor	ax, ax	false	-	-	1503
30	50	push	ax	false	-	-	609
31	9aec09ae1b	lcall	0x1bae, 0x9ec	false	-	7086:2540	170
"#), 0, &[(4259, "int_to_real".into()), (4245, "real_mul".into()), (4239, "real_mul".into()), (4263, "real_trunc".into()), (2540, "text_write_long".into()), (2404, "text_write_str".into()), (2112, "text_writeln".into()), (1268, "io_check".into())].into()), "((s9:realtrunc,(s5:frame,-4),s1:*,b:820000000000,0),36)");
    check(4, s1a::write_stmt(&instructions(r#"
0	bf025a	mov	di, 0x5a02	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	8b46fc	mov	ax, word ptr [bp - 4]	false	-	-	460
8	99	cdq		false	-	-	64
9	9aa310ae1b	lcall	0x1bae, 0x10a3	false	-	7086:4259	170
14	b98200	mov	cx, 0x82	false	-	-	460
17	31f6	xor	si, si	false	-	-	1503
19	31ff	xor	di, di	false	-	-	1503
21	9a9510ae1b	lcall	0x1bae, 0x1095	false	-	7086:4245	170
26	9aa710ae1b	lcall	0x1bae, 0x10a7	false	-	7086:4263	170
31	52	push	dx	false	-	-	609
32	50	push	ax	false	-	-	609
33	31c0	xor	ax, ax	false	-	-	1503
35	50	push	ax	false	-	-	609
36	9aec09ae1b	lcall	0x1bae, 0x9ec	false	-	7086:2540	170
41	9a4008ae1b	lcall	0x1bae, 0x840	false	-	7086:2112	170
46	9af404ae1b	lcall	0x1bae, 0x4f4	false	-	7086:1268	170
"#), 0, &[(4259, "int_to_real".into()), (4245, "real_div".into()), (4239, "real_mul".into()), (4263, "real_trunc".into()), (2540, "text_write_long".into()), (2404, "text_write_str".into()), (2112, "text_writeln".into()), (1268, "io_check".into())].into(), None, None, None, None).map(|(file, groups, wl, len)| (file, Tuple(groups), wl, len)), "(23042,((s9:realtrunc,(s5:frame,-4),s1:/,b:820000000000,0)),true,51)");
    check(5, s1a::real_trunc_group(&instructions(r#"
0	a16212	mov	ax, word ptr [0x1262]	false	-	-	460
3	8b166612	mov	dx, word ptr [0x1266]	false	-	-	460
7	9aa310ae1b	lcall	0x1bae, 0x10a3	false	-	7086:4259	170
12	b98800	mov	cx, 0x88	false	-	-	460
15	31f6	xor	si, si	false	-	-	1503
17	bf0034	mov	di, 0x3400	false	-	-	460
20	9a9510ae1b	lcall	0x1bae, 0x1095	false	-	7086:4245	170
25	9aa710ae1b	lcall	0x1bae, 0x10a7	false	-	7086:4263	170
30	52	push	dx	false	-	-	609
31	50	push	ax	false	-	-	609
32	31c0	xor	ax, ax	false	-	-	1503
34	50	push	ax	false	-	-	609
35	9aec09ae1b	lcall	0x1bae, 0x9ec	false	-	7086:2540	170
"#), 0, &[(4259, "int_to_real".into()), (4245, "real_div".into()), (4239, "real_mul".into()), (4263, "real_trunc".into()), (2540, "text_write_long".into()), (2404, "text_write_str".into()), (2112, "text_writeln".into()), (1268, "io_check".into())].into()), "null");
}

#[test]
fn val_call_shapes() {
    check(0, s1a::val_call(&instructions(r#"
0	bf6600	mov	di, 0x66	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	bf7e00	mov	di, 0x7e	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9aae060a00	lcall	0xa, 0x6ae	false	-	10:1710	170
15	a37c00	mov	word ptr [0x7c], ax	false	-	-	460
"#), 0, &[(1710, "val_core".into())].into()), "((s4:word,124),(s6:global,126),(s3:mov,102),18)");
    check(1, s1a::val_call(&instructions(r#"
0	8d7efc	lea	di, [bp - 4]	false	-	-	332
3	16	push	ss	false	-	-	609
4	57	push	di	false	-	-	609
5	bf7001	mov	di, 0x170	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9aae060a00	lcall	0xa, 0x6ae	false	-	10:1710	170
15	8946fe	mov	word ptr [bp - 2], ax	false	-	-	460
"#), 0, &[(1710, "val_core".into())].into()), "((s5:lword,2),(s6:global,368),(s3:lea,4),18)");
    check(2, s1a::val_call(&instructions(r#"
0	8dbe00fd	lea	di, [bp - 0x300]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	8d7efc	lea	di, [bp - 4]	false	-	-	332
9	16	push	ss	false	-	-	609
10	57	push	di	false	-	-	609
11	9aae060a00	lcall	0xa, 0x6ae	false	-	10:1710	170
16	c47e04	les	di, ptr [bp + 4]	false	-	-	334
19	268905	mov	word ptr es:[di], ax	false	-	-	460
"#), 0, &[(1710, "val_core".into())].into()), "((s5:fword,4),(s5:local,4),(s3:lea,768),22)");
    check(3, s1a::val_call(&instructions(r#"
0	bf6600	mov	di, 0x66	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	bf7e00	mov	di, 0x7e	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9aae060a00	lcall	0xa, 0x6ae	false	-	10:1710	170
15	a36c01	mov	word ptr [0x16c], ax	false	-	-	460
18	89166e01	mov	word ptr [0x16e], dx	false	-	-	460
"#), 0, &[(1710, "val_core".into())].into()), "((s4:long,364),(s6:global,126),(s3:mov,102),22)");
    check(4, s1a::val_call(&instructions(r#"
0	bf6600	mov	di, 0x66	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	bf7e00	mov	di, 0x7e	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9aae060a00	lcall	0xa, 0x6ae	false	-	10:1710	170
15	a26a01	mov	byte ptr [0x16a], al	false	-	-	460
"#), 0, &[(1710, "val_core".into())].into()), "((s4:byte,362),(s6:global,126),(s3:mov,102),18)");
    check(5, s1a::val_call(&instructions(r#"
0	bf6600	mov	di, 0x66	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	bf7e00	mov	di, 0x7e	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9aae060a00	lcall	0xa, 0x6ae	false	-	10:1710	170
15	a37c00	mov	word ptr [0x7c], ax	false	-	-	460
"#), 0, &[(1710, "str_insert".into())].into()), "null");
    check(6, s1a::val_call(&instructions(r#"
0	bf6600	mov	di, 0x66	true	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	bf7e00	mov	di, 0x7e	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9aae060a00	lcall	0xa, 0x6ae	false	-	10:1710	170
15	a37c00	mov	word ptr [0x7c], ax	false	-	-	460
"#), 0, &[(1710, "val_core".into())].into()), "null");
}

#[test]
fn assign_local_call_shape() {
    check(0, s1a::assign_local_call(&instructions(r#"
768	8dbefefe	lea	di, [bp - 0x102]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bfe638	mov	di, 0x38e6	false	-	-	460
777	0e	push	cs	false	-	-	609
778	57	push	di	false	-	-	609
779	9a4905ae1b	lcall	x	true	-	7086:1353	170
"#), 0, &[(1353, "file_assign".into())].into()), "(258,14566,16)");
    check(1, s1a::assign_local_call(&instructions(r#"
768	bf0200	mov	di, 2	false	-	-	460
771	1e	push	ds	false	-	-	609
772	57	push	di	false	-	-	609
774	bfe638	mov	di, 0x38e6	false	-	-	460
777	0e	push	cs	false	-	-	609
778	57	push	di	false	-	-	609
779	9a4905ae1b	lcall	x	true	-	7086:1353	170
"#), 0, &[(1353, "file_assign".into())].into()), "null");
    check(2, s1a::assign_local_call(&instructions(r#"
768	8d7606	lea	di, [bp + 6]	false	-	-	332
771	16	push	ss	false	-	-	609
772	57	push	di	false	-	-	609
774	bfe638	mov	di, 0x38e6	false	-	-	460
777	0e	push	cs	false	-	-	609
778	57	push	di	false	-	-	609
779	9a4905ae1b	lcall	x	true	-	7086:1353	170
"#), 0, &[(1353, "file_assign".into())].into()), "null");
}

#[test]
fn reset_rewrite_sized_call_shape() {
    check(0, s1a::reset_rewrite_sized_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	6a01	push	push 1	false	-	-	609
776	9a150a341a	lcall	x	true	-	6708:2581	170
"#), 0, &[(2581, "file_open_reset_untyped".into()), (868, "file_open_reset".into())].into()), "(-128,false,1,13)");
    check(1, s1a::reset_rewrite_sized_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	680002	push	push 0x200	false	-	-	609
776	9a150a341a	lcall	x	true	-	6708:2581	170
"#), 0, &[(2581, "file_open_reset_untyped".into()), (868, "file_open_reset".into())].into()), "(-128,false,512,14)");
    check(2, s1a::reset_rewrite_sized_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	b80100	mov	mov ax, 1	false	-	-	460
777	50	push	push ax	false	-	-	609
776	9a150a341a	lcall	x	true	-	6708:2581	170
"#), 0, &[(2581, "file_open_reset_untyped".into()), (868, "file_open_reset".into())].into()), "(-128,false,1,15)");
    check(3, s1a::reset_rewrite_sized_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	6a01	push	push 1	false	-	-	609
776	9a6403ae1b	lcall	x	true	-	7086:868	170
"#), 0, &[(2581, "file_open_reset_untyped".into()), (868, "file_open_reset".into())].into()), "null");
    check(4, s1a::reset_rewrite_sized_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	6a01	push	push 1	true	-	-	609
776	9a150a341a	lcall	x	true	-	6708:2581	170
"#), 0, &[(2581, "file_open_reset_untyped".into()), (868, "file_open_reset".into())].into()), "null");
    check(5, s1a::reset_rewrite_sized_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	50	push	push ax	false	-	-	609
776	9a150a341a	lcall	x	true	-	6708:2581	170
"#), 0, &[(2581, "file_open_reset_untyped".into()), (868, "file_open_reset".into())].into()), "null");
}

#[test]
fn seek_const_call_shape() {
    check(0, s1a::seek_const_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	6a02	push	push 2	false	-	-	609
776	6800f7	push	push 0xf700	false	-	-	609
778	9a680b341a	lcall	x	true	-	6708:2920	170
"#), 0, &[(2920, "file_seek".into())].into()), "(-128,194304,16)");
    check(1, s1a::seek_const_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	b80300	mov	mov ax, 3	false	-	-	460
777	33d2	xor	xor dx, dx	false	-	-	1503
779	52	push	push dx	false	-	-	609
780	50	push	push ax	false	-	-	609
778	9a680b341a	lcall	x	true	-	6708:2920	170
"#), 0, &[(2920, "file_seek".into())].into()), "(-128,3,18)");
    check(2, s1a::seek_const_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	ff361086	push	push word ptr [0x8610]	false	-	-	609
778	ff360e86	push	push word ptr [0x860e]	false	-	-	609
778	9a680b341a	lcall	x	true	-	6708:2920	170
"#), 0, &[(2920, "file_seek".into())].into()), "null");
    check(3, s1a::seek_const_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	6a02	push	push 2	false	-	-	609
776	6800f7	push	push 0xf700	false	-	-	609
778	9a680b341a	lcall	x	true	-	6708:2920	170
"#), 0, &[(2920, "file_block_read".into())].into()), "null");
    check(4, s1a::seek_const_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	6a02	push	push 2	true	-	-	609
776	6800f7	push	push 0xf700	false	-	-	609
778	9a680b341a	lcall	x	true	-	6708:2920	170
"#), 0, &[(2920, "file_seek".into())].into()), "null");
}

#[test]
fn block_transfer_call_shape() {
    check(0, s1a::block_transfer_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bfda04	mov	di, 0x4da	false	-	-	460
777	1e	push	ds	false	-	-	609
778	57	push	di	false	-	-	609
779	6800fa	push	push 0xfa00	false	-	-	609
782	31c0	xor	xor ax, ax	false	-	-	1503
784	50	push	push ax	false	-	-	609
785	50	push	push ax	false	-	-	609
800	9a000b341a	lcall	x	true	-	6708:2816	170
"#), 0, &[(2816, "file_block_read".into()), (2823, "file_block_write".into())].into()), "(-128,false,s6:global,1242,64000,null,null,23)");
    check(1, s1a::block_transfer_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	8dbe78fc	lea	di, [bp - 0x388]	false	-	-	332
778	16	push	ss	false	-	-	609
779	57	push	di	false	-	-	609
780	6a12	push	push 0x12	false	-	-	609
782	8d7efe	lea	di, [bp - 2]	false	-	-	332
785	16	push	ss	false	-	-	609
786	57	push	di	false	-	-	609
800	9a070b341a	lcall	x	true	-	6708:2823	170
"#), 0, &[(2816, "file_block_read".into()), (2823, "file_block_write".into())].into()), "(-128,true,s5:frame,-904,18,s5:frame,-2,24)");
    check(2, s1a::block_transfer_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	8dbe78fc	lea	di, [bp - 0x388]	false	-	-	332
778	16	push	ss	false	-	-	609
779	57	push	di	false	-	-	609
780	b86400	mov	mov ax, 100	false	-	-	460
783	50	push	push ax	false	-	-	609
782	31c0	xor	xor ax, ax	false	-	-	1503
784	50	push	push ax	false	-	-	609
785	50	push	push ax	false	-	-	609
800	9a000b341a	lcall	x	true	-	6708:2816	170
"#), 0, &[(2816, "file_block_read".into()), (2823, "file_block_write".into())].into()), "(-128,false,s5:frame,-904,100,null,null,25)");
    check(3, s1a::block_transfer_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	c43e0ac6	les	di, [0xc60a]	false	-	-	334
778	06	push	es	false	-	-	609
779	57	push	di	false	-	-	609
779	6800fa	push	push 0xfa00	false	-	-	609
782	31c0	xor	xor ax, ax	false	-	-	1503
784	50	push	push ax	false	-	-	609
785	50	push	push ax	false	-	-	609
800	9a000b341a	lcall	x	true	-	6708:2816	170
"#), 0, &[(2816, "file_block_read".into()), (2823, "file_block_write".into())].into()), "(-128,false,s4:gles,50698,64000,null,null,24)");
    check(4, s1a::block_transfer_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	c4be7cff	les	di, [bp - 0x84]	false	-	-	334
778	06	push	es	false	-	-	609
779	57	push	di	false	-	-	609
779	6800fa	push	push 0xfa00	false	-	-	609
782	31c0	xor	xor ax, ax	false	-	-	1503
784	50	push	push ax	false	-	-	609
785	50	push	push ax	false	-	-	609
800	9a000b341a	lcall	x	true	-	6708:2816	170
"#), 0, &[(2816, "file_block_read".into()), (2823, "file_block_write".into())].into()), "(-128,false,s4:fles,-132,64000,null,null,24)");
    check(5, s1a::block_transfer_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf0000	mov	di, 0	false	-	-	460
777	b800a0	mov	mov ax, 0xa000	false	-	-	460
780	50	push	push ax	false	-	-	609
781	57	push	di	false	-	-	609
779	6800fa	push	push 0xfa00	false	-	-	609
782	31c0	xor	xor ax, ax	false	-	-	1503
784	50	push	push ax	false	-	-	609
785	50	push	push ax	false	-	-	609
800	9a000b341a	lcall	x	true	-	6708:2816	170
"#), 0, &[(2816, "file_block_read".into()), (2823, "file_block_write".into())].into()), "(-128,false,s3:abs,(40960,0),64000,null,null,26)");
    check(6, s1a::block_transfer_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	b800a0	mov	mov ax, 0xa000	false	-	-	460
777	50	push	push ax	false	-	-	609
778	31ff	xor	xor di, di	false	-	-	1503
780	07	pop	pop es	false	-	-	585
781	06	push	push es	false	-	-	609
782	57	push	di	false	-	-	609
779	6800fa	push	push 0xfa00	false	-	-	609
782	31c0	xor	xor ax, ax	false	-	-	1503
784	50	push	push ax	false	-	-	609
785	50	push	push ax	false	-	-	609
800	9a000b341a	lcall	x	true	-	6708:2816	170
"#), 0, &[(2816, "file_block_read".into()), (2823, "file_block_write".into())].into()), "(-128,false,s3:mem,(40960,0),64000,null,null,27)");
    check(7, s1a::block_transfer_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bfda04	mov	di, 0x4da	false	-	-	460
777	1e	push	ds	false	-	-	609
778	57	push	di	false	-	-	609
779	a11086	mov	ax, [0x8610]	false	-	-	460
782	50	push	push ax	false	-	-	609
782	31c0	xor	xor ax, ax	false	-	-	1503
784	50	push	push ax	false	-	-	609
785	50	push	push ax	false	-	-	609
800	9a000b341a	lcall	x	true	-	6708:2816	170
"#), 0, &[(2816, "file_block_read".into()), (2823, "file_block_write".into())].into()), "null");
    check(8, s1a::block_transfer_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	8bf8	mov	di, ax	false	-	-	460
779	6800fa	push	push 0xfa00	false	-	-	609
782	31c0	xor	xor ax, ax	false	-	-	1503
784	50	push	push ax	false	-	-	609
785	50	push	push ax	false	-	-	609
800	9a000b341a	lcall	x	true	-	6708:2816	170
"#), 0, &[(2816, "file_block_read".into()), (2823, "file_block_write".into())].into()), "null");
    check(9, s1a::block_transfer_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bfda04	mov	di, 0x4da	false	-	-	460
777	1e	push	ds	false	-	-	609
778	57	push	di	false	-	-	609
779	6800fa	push	push 0xfa00	false	-	-	609
782	31c0	xor	xor ax, ax	false	-	-	1503
784	50	push	push ax	false	-	-	609
785	50	push	push ax	false	-	-	609
800	9a680b341a	lcall	x	true	-	6708:2920	170
"#), 0, &[(2920, "file_seek".into())].into()), "null");
    check(10, s1a::block_transfer_call(&instructions(r#"
768	8dbe80ff	lea	di, [bp - 0x80]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bfda04	mov	di, 0x4da	false	-	-	460
777	1e	push	ds	false	-	-	609
778	57	push	di	false	-	-	609
779	6800fa	push	push 0xfa00	true	-	-	609
782	31c0	xor	xor ax, ax	false	-	-	1503
784	50	push	push ax	false	-	-	609
785	50	push	push ax	false	-	-	609
800	9a000b341a	lcall	x	true	-	6708:2816	170
"#), 0, &[(2816, "file_block_read".into()), (2823, "file_block_write".into())].into()), "null");
}

#[test]
fn move_fillchar_call_shape() {
    check(0, s1a::move_call(&instructions(r#"
768	c4be7cff	les	di, [bp - 0x84]	false	-	-	334
772	06	push	es	false	-	-	609
773	57	push	di	false	-	-	609
774	bf0000	mov	di, 0	false	-	-	460
777	b800a0	mov	mov ax, 0xa000	false	-	-	460
780	50	push	push ax	false	-	-	609
781	57	push	di	false	-	-	609
782	6800fa	push	push 0xfa00	false	-	-	609
785	9a801c341a	lcall	x	true	-	6708:7296	170
"#), 0, &[(7296, "move".into()), (7332, "fill_char".into())].into()), "(s4:fles,-132,s3:abs,(40960,0),64000,22)");
    check(1, s1a::move_call(&instructions(r#"
768	bfda04	mov	di, 0x4da	false	-	-	460
771	1e	push	ds	false	-	-	609
772	57	push	di	false	-	-	609
773	8dbe78fc	lea	di, [bp - 0x388]	false	-	-	332
777	16	push	ss	false	-	-	609
778	57	push	di	false	-	-	609
779	b86400	mov	mov ax, 100	false	-	-	460
782	50	push	push ax	false	-	-	609
785	9a801c341a	lcall	x	true	-	6708:7296	170
"#), 0, &[(7296, "move".into()), (7332, "fill_char".into())].into()), "(s6:global,1242,s5:frame,-904,100,20)");
    check(2, s1a::fillchar_call(&instructions(r#"
768	c43ebc03	les	di, [0x3bc]	false	-	-	334
772	06	push	es	false	-	-	609
773	57	push	di	false	-	-	609
774	68fc0f	push	push 0xffc	false	-	-	609
777	6a80	push	push -0x80	false	-	-	609
779	9aa41c341a	lcall	x	true	-	6708:7332	170
"#), 0, &[(7296, "move".into()), (7332, "fill_char".into())].into()), "(s4:gles,956,4092,128,16)");
    check(3, s1a::fillchar_call(&instructions(r#"
768	bfda04	mov	di, 0x4da	false	-	-	460
771	1e	push	ds	false	-	-	609
772	57	push	di	false	-	-	609
779	b86400	mov	mov ax, 100	false	-	-	460
782	50	push	push ax	false	-	-	609
777	b007	mov	mov al, 7	false	-	-	460
779	50	push	push ax	false	-	-	609
779	9aa41c341a	lcall	x	true	-	6708:7332	170
"#), 0, &[(7296, "move".into()), (7332, "fill_char".into())].into()), "(s6:global,1242,100,7,17)");
    check(4, s1a::fillchar_call(&instructions(r#"
768	bfda04	mov	di, 0x4da	false	-	-	460
771	1e	push	ds	false	-	-	609
772	57	push	di	false	-	-	609
779	b86400	mov	mov ax, 100	false	-	-	460
782	50	push	push ax	false	-	-	609
777	680007	push	push 7	false	-	-	609
779	9aa41c341a	lcall	x	true	-	6708:7332	170
"#), 0, &[(7296, "move".into()), (7332, "fill_char".into())].into()), "null");
    check(5, s1a::move_call(&instructions(r#"
768	8bf8	mov	di, ax	false	-	-	460
774	bf0000	mov	di, 0	false	-	-	460
777	b800a0	mov	mov ax, 0xa000	false	-	-	460
780	50	push	push ax	false	-	-	609
781	57	push	di	false	-	-	609
782	6800fa	push	push 0xfa00	false	-	-	609
785	9a801c341a	lcall	x	true	-	6708:7296	170
"#), 0, &[(7296, "move".into()), (7332, "fill_char".into())].into()), "null");
    check(6, s1a::move_call(&instructions(r#"
768	c4be7cff	les	di, [bp - 0x84]	false	-	-	334
772	06	push	es	false	-	-	609
773	57	push	di	false	-	-	609
774	bf0000	mov	di, 0	false	-	-	460
777	b800a0	mov	mov ax, 0xa000	false	-	-	460
780	50	push	push ax	false	-	-	609
781	57	push	di	false	-	-	609
782	6800fa	push	push 0xfa00	false	-	-	609
785	9a000b341a	lcall	x	true	-	6708:2816	170
"#), 0, &[(2816, "file_block_read".into())].into()), "null");
    check(7, s1a::move_call(&instructions(r#"
768	c4be7cff	les	di, [bp - 0x84]	false	-	-	334
772	06	push	es	false	-	-	609
773	57	push	di	false	-	-	609
774	bf0000	mov	di, 0	false	-	-	460
777	b800a0	mov	mov ax, 0xa000	false	-	-	460
780	50	push	push ax	false	-	-	609
781	57	push	di	false	-	-	609
782	6800fa	push	push 0xfa00	true	-	-	609
785	9a801c341a	lcall	x	true	-	6708:7296	170
"#), 0, &[(7296, "move".into()), (7332, "fill_char".into())].into()), "null");
}

#[test]
fn frame_long_group_shape() {
    check(0, s1a::write_stmt(&instructions(r#"
768	bf0200	mov	di, 2	false	-	-	460
771	1e	push	ds	false	-	-	609
772	57	push	di	false	-	-	609
773	8b86e6f9	mov	ax, word ptr [bp - 0x61a]	false	-	-	460
772	99	cdq		false	-	-	64
773	52	push	dx	false	-	-	609
774	50	push	ax	false	-	-	609
775	31c0	xor	ax, ax	false	-	-	1503
777	50	push	ax	false	-	-	609
778	9aec09ae1b	lcall	x	true	-	7086:2540	170
783	9a4008ae1b	lcall	x	true	-	7086:2112	170
788	9af404ae1b	lcall	x	true	-	7086:1268	170
"#), 0, &[(2540, "text_write_long".into()), (2112, "text_writeln".into()), (1268, "io_check".into())].into(), None, None, None, None).map(|(file, groups, wl, len)| (file, Tuple(groups), wl, len)), "(2,((s6:llocal,1562,0)),true,30)");
}

#[test]
fn frame_word_arg_parses() {
    check(0, word_call(&instructions(r#"
768	8dbefeff	lea	di, [bp - 0x102]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	ff7608	push	word ptr [bp + 8]	false	-	-	609
777	0e	push	cs	false	-	-	609
778	e8f500	call	0x400	false	1024	-	62
"#), 0, [1024].into(), [(1024, 6)].into(), Some(3415), false, None, 0), "(1024,[(s3:far,2,0),(s4:word,1,3)],13)");
    check(1, word_call(&instructions(r#"
768	50	push	ax	false	-	-	609
769	e8f500	call	0x400	false	1024	-	62
"#), 0, [1024].into(), [(1024, 2)].into(), Some(3415), false, None, 0), "null");
}

#[test]
fn calldef_opens_chain() {
    check(0, s1a::str_expr_calldef(&instructions(r#"
768	8dbe00fd	lea	di, [bp - 0x300]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	b80700	mov	ax, 7	false	-	-	460
777	50	push	ax	false	-	-	609
778	0e	push	cs	false	-	-	609
779	e8f500	call	0x400	false	1024	-	62
"#), 0, &[1024].into(), &[(1024, 6)].into(), &[].into(), Some(3415)).map(|(temp, target, args, len)| (temp, target, List(args), len)), "(768,1024,[(s3:far,2,0),(s4:word,1,3)],14)");
    check(1, s1a::str_expr_calldef(&instructions(r#"
768	8dbe00fd	lea	di, [bp - 0x300]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	b80700	mov	ax, 7	false	-	-	460
777	50	push	ax	false	-	-	609
778	0e	push	cs	false	-	-	609
779	e8f500	call	0x400	false	1024	-	62
"#), 0, &[1024].into(), &[(1024, 2)].into(), &[].into(), Some(3415)).map(|(temp, target, args, len)| (temp, target, List(args), len)), "null");
}

#[test]
fn str_eq_cmp_local_lea_form() {
    check(0, s1a::str_eq_cmp(&instructions(r#"
0	8dbefeff	lea	di, [bp - 2]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bfc05f	mov	di, 0x5fc0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
16	7505	jne	0x1d	false	29	-	265
"#), 0, &[(2519, "str_eq".into())].into(), false, None), "null");
    check(1, s1a::str_eq_cmp(&instructions(r#"
0	8dbefeff	lea	di, [bp - 2]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bfc05f	mov	di, 0x5fc0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
16	7505	jne	0x1d	false	29	-	265
"#), 0, &[(2519, "str_eq".into())].into(), true, None), "(2,24512,29,18,s1:=)");
    check(2, s1a::str_eq_cmp(&instructions(r#"
0	8d76f9	lea	si, [bp - 7]	false	-	-	332
4	16	push	ss	false	-	-	609
5	56	push	si	false	-	-	609
6	bfc05f	mov	di, 0x5fc0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
16	7505	jne	0x1d	false	29	-	265
"#), 0, &[(2519, "str_eq".into())].into(), true, None), "(7,24512,29,17,s1:=)");
    check(3, s1a::str_eq_cmp(&instructions(r#"
0	8d7606	lea	di, [bp + 6]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bfc05f	mov	di, 0x5fc0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
16	7505	jne	0x1d	false	29	-	265
"#), 0, &[(2519, "str_eq".into())].into(), true, None), "null");
    check(4, s1a::str_eq_cmp(&instructions(r#"
0	8d45f9	lea	ax, [bp - 7]	false	-	-	332
4	16	push	ss	false	-	-	609
5	50	push	ax	false	-	-	609
6	bfc05f	mov	di, 0x5fc0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
16	7505	jne	0x1d	false	29	-	265
"#), 0, &[(2519, "str_eq".into())].into(), true, None), "null");
    check(5, s1a::str_eq_cmp(&instructions(r#"
0	8dbefeff	lea	di, [bp - 2]	false	-	-	332
4	16	push	ss	false	-	-	609
5	56	push	si	false	-	-	609
6	bfc05f	mov	di, 0x5fc0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
16	7505	jne	0x1d	false	29	-	265
"#), 0, &[(2519, "str_eq".into())].into(), true, None), "null");
    check(6, s1a::str_eq_cmp(&instructions(r#"
0	8d3e3412	lea	di, [0x1234]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bfc05f	mov	di, 0x5fc0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
16	7505	jne	0x1d	false	29	-	265
"#), 0, &[(2519, "str_eq".into())].into(), true, None), "null");
}

#[test]
fn or_chain_local_lea_rungs() {
    check(0, s1a::or_chain(&instructions(r#"
0	8dbefeff	lea	di, [bp - 2]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bfc05f	mov	di, 0x5fc0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
16	7412	je	0x24	false	36	-	260
18	8dbefcff	lea	di, [bp - 4]	false	-	-	332
22	16	push	ss	false	-	-	609
23	57	push	di	false	-	-	609
24	bfd05f	mov	di, 0x5fd0	false	-	-	460
27	0e	push	cs	false	-	-	609
28	57	push	di	false	-	-	609
29	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
34	750c	jne	0x30	false	48	-	265
"#), 0, &[(2519, "str_eq".into())].into(), false).map(|(tests, body, end, len)| (List(tests), body, end, len)), "null");
    check(1, s1a::or_chain(&instructions(r#"
0	8dbefeff	lea	di, [bp - 2]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bfc05f	mov	di, 0x5fc0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
16	7412	je	0x24	false	36	-	260
18	8dbefcff	lea	di, [bp - 4]	false	-	-	332
22	16	push	ss	false	-	-	609
23	57	push	di	false	-	-	609
24	bfd05f	mov	di, 0x5fd0	false	-	-	460
27	0e	push	cs	false	-	-	609
28	57	push	di	false	-	-	609
29	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
34	750c	jne	0x30	false	48	-	265
"#), 0, &[(2519, "str_eq".into())].into(), true).map(|(tests, body, end, len)| (List(tests), body, end, len)), "([(2,24512),(4,24528)],36,48,36)");
    check(2, s1a::or_chain(&instructions(r#"
0	8dbefeff	lea	di, [bp - 2]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bfc05f	mov	di, 0x5fc0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
16	7412	je	0x24	false	36	-	260
18	bf0002	mov	di, 0x200	false	-	-	460
21	1e	push	ds	false	-	-	609
22	57	push	di	false	-	-	609
23	bfd05f	mov	di, 0x5fd0	false	-	-	460
26	0e	push	cs	false	-	-	609
27	57	push	di	false	-	-	609
28	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
33	750d	jne	0x30	false	48	-	265
"#), 0, &[(2519, "str_eq".into())].into(), false).map(|(tests, body, end, len)| (List(tests), body, end, len)), "null");
    check(3, s1a::or_chain(&instructions(r#"
0	8dbefeff	lea	di, [bp - 2]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bfc05f	mov	di, 0x5fc0	false	-	-	460
9	0e	push	cs	false	-	-	609
10	57	push	di	false	-	-	609
11	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
16	7412	je	0x24	false	36	-	260
18	bf0002	mov	di, 0x200	false	-	-	460
21	1e	push	ds	false	-	-	609
22	57	push	di	false	-	-	609
23	bfd05f	mov	di, 0x5fd0	false	-	-	460
26	0e	push	cs	false	-	-	609
27	57	push	di	false	-	-	609
28	9ad709711c	lcall	0x1c71, 0x9d7	true	-	7281:2519	170
33	750d	jne	0x30	false	48	-	265
"#), 0, &[(2519, "str_eq".into())].into(), true).map(|(tests, body, end, len)| (List(tests), body, end, len)), "null");
}

#[test]
fn num_or_chain_shape() {
    check(0, s1a::num_or_chain(&instructions(r#"
0	833e500001	cmp	0x50	false	-	-	105
5	74f9	je	0x100	false	256	-	260
7	833e500002	cmp	0x50	false	-	-	105
12	7502	jne	0x110	false	272	-	265
256	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "([(s3:mem,80,1,true,1,s2:je,256,7),(s3:mem,80,2,true,1,s3:jne,272,7)],256,272,14)");
    check(1, s1a::num_or_chain(&instructions(r#"
0	833e500001	cmp	0x50	false	-	-	105
5	74f9	je	0x100	false	256	-	260
7	833e500002	cmp	0x50	false	-	-	105
12	74f2	je	0x100	false	256	-	260
14	833e500003	cmp	0x50	false	-	-	105
19	7efb	jle	0x110	false	272	-	263
256	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "([(s3:mem,80,1,true,1,s2:je,256,7),(s3:mem,80,2,true,1,s2:je,256,7),(s3:mem,80,3,true,1,s3:jle,272,7)],256,272,21)");
    check(2, s1a::num_or_chain(&instructions(r#"
0	833e500001	cmp	0x50	false	-	-	105
5	74f9	je	0x100	false	256	-	260
7	833e500002	cmp	0x50	false	-	-	105
7	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "null");
    check(3, s1a::num_or_chain(&instructions(r#"
0	833e500001	cmp	0x50	false	-	-	105
5	74f9	je	0x100	false	256	-	260
7	833e500002	cmp	0x50	false	-	-	105
12	75f2	jne	0x100	false	256	-	265
256	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "null");
    check(4, s1a::num_or_chain(&instructions(r#"
0	833e500001	cmp	0x50	false	-	-	105
5	74f9	je	0x100	false	256	-	260
7	833e500002	cmp	0x50	false	-	-	105
12	7502	jne	0x110	false	272	-	265
257	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "null");
    check(5, s1a::num_or_chain(&instructions(r#"
0	833e500001	cmp	0x50	false	-	-	105
5	7400	je	0x7	false	7	-	260
7	e91600	jmp	0x20	false	32	-	172
256	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "null");
    check(6, s1a::num_or_chain(&instructions(r#"
0	833e500001	cmp	0x50	false	-	-	105
5	77f9	ja	0x100	false	256	-	255
7	833e500002	cmp	0x50	false	-	-	105
12	7602	jbe	0x110	false	272	-	256
256	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "([(s3:mem,80,1,true,1,s2:ja,256,7),(s3:mem,80,2,true,1,s3:jbe,272,7)],256,272,14)");
    check(7, s1a::num_or_chain(&instructions(r#"
0	833e500001	cmp	0x50	false	-	-	105
5	7503	jne	0xa	false	10	-	265
7	e99f00	jmp	0xa9	false	169	-	172
10	833e500002	cmp	0x50	false	-	-	105
15	7403	je	0x14	false	20	-	260
17	e99500	jmp	0xa9	false	169	-	172
20	833e500003	cmp	0x50	false	-	-	105
25	7503	jne	0x1e	false	30	-	265
27	e98b00	jmp	0xa9	false	169	-	172
30	833e500004	cmp	0x50	false	-	-	105
35	7503	jne	0x28	false	40	-	265
37	e98100	jmp	0xa9	false	169	-	172
40	833e500005	cmp	0x50	false	-	-	105
45	747a	je	0xa9	false	169	-	260
47	833e500006	cmp	0x50	false	-	-	105
52	7473	je	0xa9	false	169	-	260
54	833e500007	cmp	0x50	false	-	-	105
59	746c	je	0xa9	false	169	-	260
61	833e500008	cmp	0x50	false	-	-	105
66	7465	je	0xa9	false	169	-	260
68	833e500009	cmp	0x50	false	-	-	105
73	745e	je	0xa9	false	169	-	260
75	833e50000a	cmp	0x50	false	-	-	105
80	7457	je	0xa9	false	169	-	260
82	833e50000b	cmp	0x50	false	-	-	105
87	7450	je	0xa9	false	169	-	260
89	833e50000c	cmp	0x50	false	-	-	105
94	7449	je	0xa9	false	169	-	260
96	833e50000d	cmp	0x50	false	-	-	105
101	7442	je	0xa9	false	169	-	260
103	833e50000e	cmp	0x50	false	-	-	105
108	743b	je	0xa9	false	169	-	260
110	833e50000f	cmp	0x50	false	-	-	105
115	7434	je	0xa9	false	169	-	260
117	833e500010	cmp	0x50	false	-	-	105
122	742d	je	0xa9	false	169	-	260
124	833e500011	cmp	0x50	false	-	-	105
129	7426	je	0xa9	false	169	-	260
131	833e500012	cmp	0x50	false	-	-	105
136	741f	je	0xa9	false	169	-	260
138	833e500013	cmp	0x50	false	-	-	105
143	7418	je	0xa9	false	169	-	260
145	833e500014	cmp	0x50	false	-	-	105
150	7411	je	0xa9	false	169	-	260
152	833e500015	cmp	0x50	false	-	-	105
157	740a	je	0xa9	false	169	-	260
159	833e500016	cmp	0x50	false	-	-	105
164	7403	je	0xa9	false	169	-	260
166	e95702	jmp	0x300	false	768	-	172
169	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "([(s3:mem,80,1,true,1,s2:je,169,10),(s3:mem,80,2,true,1,s2:je,169,10),(s3:mem,80,3,true,1,s2:je,169,10),(s3:mem,80,4,true,1,s2:je,169,10),(s3:mem,80,5,true,1,s2:je,169,7),(s3:mem,80,6,true,1,s2:je,169,7),(s3:mem,80,7,true,1,s2:je,169,7),(s3:mem,80,8,true,1,s2:je,169,7),(s3:mem,80,9,true,1,s2:je,169,7),(s3:mem,80,10,true,1,s2:je,169,7),(s3:mem,80,11,true,1,s2:je,169,7),(s3:mem,80,12,true,1,s2:je,169,7),(s3:mem,80,13,true,1,s2:je,169,7),(s3:mem,80,14,true,1,s2:je,169,7),(s3:mem,80,15,true,1,s2:je,169,7),(s3:mem,80,16,true,1,s2:je,169,7),(s3:mem,80,17,true,1,s2:je,169,7),(s3:mem,80,18,true,1,s2:je,169,7),(s3:mem,80,19,true,1,s2:je,169,7),(s3:mem,80,20,true,1,s2:je,169,7),(s3:mem,80,21,true,1,s2:je,169,7),(s3:mem,80,22,true,1,s7:je-over,768,10)],169,768,169)");
}

#[test]
fn arith_test_shapes() {
    check(0, s1a::arith_test(&instructions(r#"
0	b80a00	mov	ax, 0xa	false	-	-	460
3	f7265000	mul	[V]	false	-	-	498
7	3b065200	cmp	ax, [W]	false	-	-	105
11	7302	jae	0xf	false	15	-	254
"#), 0), "(s3:mul,10,80,82,s3:jae,15,13)");
    check(1, s1a::arith_cond_text(("mul".into(), 10, 80, 82, "jae".into(), 15, 13), &[(80, ("V".into(), "word".into())), (82, ("W".into(), "word".into()))].into(), "", false), "s10:10 * V < W");
    check(2, s1a::arith_cond_text(("mul".into(), 10, 80, 82, "jae".into(), 15, 13), &[(80, ("V".into(), "word".into())), (82, ("W".into(), "word".into()))].into(), "", true), "s11:10 * V >= W");
    check(3, s1a::arith_cond_text(("mul".into(), 10, 80, 82, "jae".into(), 15, 13), &[(80, ("A".into(), "integer".into())), (82, ("B".into(), "integer".into()))].into(), "", false), "null");
    check(4, s1a::arith_test(&instructions(r#"
0	a15000	mov	ax, [A]	false	-	-	460
3	2d0a00	sub	ax, 0xa	false	-	-	715
6	3b065200	cmp	ax, [B]	false	-	-	105
10	7d03	jge	0xf	false	15	-	261
"#), 0), "(s3:sub,80,10,82,s3:jge,15,12)");
    check(5, s1a::arith_cond_text(("sub".into(), 80, 10, 82, "jge".into(), 15, 12), &[(80, ("A".into(), "integer".into())), (82, ("B".into(), "integer".into()))].into(), "", false), "s12:(A - 10) < B");
    check(6, s1a::arith_cond_text(("sub".into(), 80, 10, 82, "jge".into(), 15, 12), &[(80, ("A".into(), "integer".into())), (82, ("B".into(), "integer".into()))].into(), "", true), "s13:(A - 10) >= B");
    check(7, s1a::arith_cond_text(("sub".into(), 80, 10, 82, "jge".into(), 15, 12), &[(80, ("V".into(), "word".into())), (82, ("W".into(), "word".into()))].into(), "", false), "null");
    check(8, s1a::arith_test(&instructions(r#"
0	a15000	mov	ax, [A]	false	-	-	460
3	051e00	add	ax, 0x1e	false	-	-	8
6	3b065200	cmp	ax, [B]	false	-	-	105
10	7e03	jle	0xf	false	15	-	263
"#), 0), "(s3:add,80,30,82,s3:jle,15,12)");
    check(9, s1a::arith_cond_text(("add".into(), 80, 30, 82, "jle".into(), 15, 12), &[(80, ("A".into(), "integer".into())), (82, ("B".into(), "integer".into()))].into(), "", false), "s12:(A + 30) > B");
    check(10, s1a::arith_cond_text(("add".into(), 80, 30, 82, "jle".into(), 15, 12), &[(80, ("A".into(), "integer".into())), (82, ("B".into(), "integer".into()))].into(), "", true), "s13:(A + 30) <= B");
    check(11, s1a::arith_cond_text(("add".into(), 80, 30, 82, "jle".into(), 15, 12), &[(80, ("V".into(), "word".into())), (82, ("W".into(), "word".into()))].into(), "", false), "null");
    check(12, s1a::arith_test(&instructions(r#"
0	a15000	mov	ax, [A]	false	-	-	460
3	83c01e	add	ax, 30	false	-	-	8
6	3b065200	cmp	ax, [B]	false	-	-	105
10	7e03	jle	0xf	false	15	-	263
"#), 0), "null");
    check(13, s1a::arith_test(&instructions(r#"
0	833e50000a	cmp	x	false	-	-	105
5	7e08	jle	0xf	false	15	-	263
"#), 0), "null");
    check(14, s1a::arith_test(&instructions(r#"
0	b80a00	mov	ax, 0xa	false	-	-	460
3	f7265000	mul	[V]	false	-	-	498
7	3b065200	cmp	ax, [W]	false	-	-	105
11	7302	jae	0xf	false	15	-	254
"#), 1), "null");
}

#[test]
fn far_and_chain_shape() {
    check(0, s1a::and_chain(&instructions(r#"
0	833e500003	cmp	0x50	false	-	-	105
5	7403	je	0xa	false	10	-	260
7	e92601	jmp	0x130	false	304	-	172
10	833e520001	cmp	0x52	false	-	-	105
15	7c03	jl	0x14	false	20	-	264
17	e91c01	jmp	0x130	false	304	-	172
20	833e540000	cmp	0x54	false	-	-	105
25	7f03	jg	0x1e	false	30	-	262
27	e91201	jmp	0x130	false	304	-	172
30	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "([(s3:mem,80,3,true,1,s2:je,10,10),(s3:mem,82,1,true,1,s2:jl,20,10),(s3:mem,84,0,true,1,s2:jg,30,10)],30,304,30)");
    check(1, s1a::and_chain(&instructions(r#"
20	833e540000	cmp	0x54	false	-	-	105
25	7f03	jg	0x1e	false	30	-	262
27	e91201	jmp	0x130	false	304	-	172
30	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "null");
    check(2, s1a::and_chain(&instructions(r#"
0	833e500003	cmp	0x50	false	-	-	105
5	7403	je	0xa	false	10	-	260
7	e93601	jmp	0x140	false	320	-	172
10	833e520001	cmp	0x52	false	-	-	105
15	7c03	jl	0x14	false	20	-	264
17	e91c01	jmp	0x130	false	304	-	172
20	833e540000	cmp	0x54	false	-	-	105
25	7f03	jg	0x1e	false	30	-	262
27	e91201	jmp	0x130	false	304	-	172
30	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "null");
    check(3, s1a::and_chain(&instructions(r#"
0	833e500003	cmp	0x50	false	-	-	105
5	7403	je	0xa	false	10	-	260
7	eb01	jmp	0x0A	false	10	-	172
10	833e520001	cmp	0x52	false	-	-	105
15	7c03	jl	0x14	false	20	-	264
17	e91c01	jmp	0x130	false	304	-	172
20	833e540000	cmp	0x54	false	-	-	105
25	7f03	jg	0x1e	false	30	-	262
27	e91201	jmp	0x130	false	304	-	172
30	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "null");
    check(4, s1a::and_chain(&instructions(r#"
0	833e500003	cmp	0x50	false	-	-	105
5	7003	jo	0xa	false	10	-	269
7	e92601	jmp	0x130	false	304	-	172
10	833e520001	cmp	0x52	false	-	-	105
15	7c03	jl	0x14	false	20	-	264
17	e91c01	jmp	0x130	false	304	-	172
"#), 0).map(|(tests, body, end, len)| (List(tests), body, end, len)), "null");
}

#[test]
fn word_mod_shr_shapes() {
    check(0, s1a::word_mod_assign(&instructions(r#"
0	a1ac01	mov	ax, word ptr [0x1ac]	false	-	-	460
3	99	cdq		false	-	-	64
4	b90400	mov	cx, 4	false	-	-	460
7	f7f9	idiv	cx	false	-	-	226
9	92	xchg	dx, ax	false	-	-	1493
10	a3ac01	mov	word ptr [0x1ac], ax	false	-	-	460
"#), 0), "(428,428,4,13)");
    check(1, s1a::word_mod_assign(&instructions(r#"
0	a1ac01	mov	ax, word ptr [0x1ac]	false	-	-	460
3	99	cdq		false	-	-	64
4	b90400	mov	cx, 4	false	-	-	460
7	f7f9	idiv	cx	false	-	-	226
9	92	xchg	dx, ax	false	-	-	1493
10	a3ad01	mov	word ptr [0x1ad], ax	false	-	-	460
"#), 0), "null");
    check(2, s1a::word_mod_assign(&instructions(r#"
0	a1ac01	mov	ax, word ptr [0x1ac]	false	-	-	460
3	99	cdq		false	-	-	64
4	b90300	mov	cx, 3	false	-	-	460
7	f7f9	idiv	cx	false	-	-	226
9	92	xchg	dx, ax	false	-	-	1493
10	a3ac01	mov	word ptr [0x1ac], ax	false	-	-	460
"#), 0), "null");
    check(3, s1a::word_shr_div_assign(&instructions(r#"
0	a1ac01	mov	ax, word ptr [0x1ac]	false	-	-	460
3	d1e8	shr	ax, 1	false	-	-	686
5	a3ac01	mov	word ptr [0x1ac], ax	false	-	-	460
"#), 0), "(428,428,2,8)");
    check(4, s1a::word_shr_div_assign(&instructions(r#"
0	a1ac01	mov	ax, word ptr [0x1ac]	false	-	-	460
3	d1e8	shr	ax, 1	false	-	-	686
5	d1e8	shr	ax, 1	false	-	-	686
7	a3ad01	mov	word ptr [0x1ad], ax	false	-	-	460
"#), 0), "(429,428,4,10)");
    check(5, s1a::word_shr_div_assign(&instructions(r#"
0	a1ac01	mov	ax, word ptr [0x1ac]	false	-	-	460
3	b103	mov	cl, 3	false	-	-	460
5	d3e8	shr	ax, cl	false	-	-	686
7	a3ac01	mov	word ptr [0x1ac], ax	false	-	-	460
"#), 0), "(428,428,8,10)");
    check(6, s1a::word_shr_div_assign(&instructions(r#"
0	a1ac01	mov	ax, word ptr [0x1ac]	false	-	-	460
3	b104	mov	cl, 4	false	-	-	460
5	d3e8	shr	ax, cl	false	-	-	686
7	a3ac01	mov	word ptr [0x1ac], ax	false	-	-	460
"#), 0), "(428,428,16,10)");
    check(7, s1a::word_shr_div_assign(&instructions(r#"
0	a1ac01	mov	ax, word ptr [0x1ac]	false	-	-	460
3	b105	mov	cl, 5	false	-	-	460
5	d3e8	shr	ax, cl	false	-	-	686
7	a3ac01	mov	word ptr [0x1ac], ax	false	-	-	460
"#), 0), "null");
    check(8, s1a::word_shr_div_assign(&instructions(r#"
0	a1ac01	mov	ax, word ptr [0x1ac]	false	-	-	460
3	d1e0	shl	ax, 1	false	-	-	683
5	a3ac01	mov	word ptr [0x1ac], ax	false	-	-	460
"#), 0), "null");
}

#[test]
fn long_far_mirror_shapes() {
    check(0, s1a::long_cond(&instructions(r#"
1024	833e020500	cmp	word ptr [0x502], 0	false	-	-	105
1029	7c10	jl	0x417	false	1047	-	264
1031	7e03	jle	0x40c	false	1036	-	263
1033	e99001	jmp	0x59c	false	1436	-	172
1036	813e0005c700	cmp	word ptr [0x500], 0xc7	false	-	-	105
1042	7203	jb	0x417	false	1047	-	257
1044	e98501	jmp	0x59c	false	1436	-	172
1047	a15400	mov	ax, word ptr [0x54]	false	-	-	460
"#), 0), "(s4:long,1280,199,true,2,s2:lt,1436,23)");
    check(1, s1a::long_cond(&instructions(r#"
1024	833e020500	cmp	word ptr [0x502], 0	false	-	-	105
1029	7f10	jg	0x417	false	1047	-	262
1031	7d03	jge	0x40c	false	1036	-	261
1033	e99001	jmp	0x59c	false	1436	-	172
1036	813e0005c700	cmp	word ptr [0x500], 0xc7	false	-	-	105
1042	7303	jae	0x417	false	1047	-	254
1044	e98501	jmp	0x59c	false	1436	-	172
1047	a15400	mov	ax, word ptr [0x54]	false	-	-	460
"#), 0), "(s4:long,1280,199,true,2,s2:ge,1436,23)");
    check(2, s1a::long_cond(&instructions(r#"
1024	833e020500	cmp	word ptr [0x502], 0	false	-	-	105
1029	7403	je	0x40a	false	1034	-	260
1031	e99001	jmp	0x59a	false	1434	-	172
1034	813e0005c700	cmp	word ptr [0x500], 0xc7	false	-	-	105
1040	7403	je	0x415	false	1045	-	260
1042	e98501	jmp	0x59a	false	1434	-	172
1045	a15400	mov	ax, word ptr [0x54]	false	-	-	460
"#), 0), "(s4:long,1280,199,true,2,s2:eq,1434,21)");
    check(3, s1a::long_cond(&instructions(r#"
1024	833e020500	cmp	word ptr [0x502], 0	false	-	-	105
1029	750b	jne	0x412	false	1042	-	265
1031	813e0005c700	cmp	word ptr [0x500], 0xc7	false	-	-	105
1037	7503	jne	0x412	false	1042	-	265
1039	e98501	jmp	0x597	false	1431	-	172
1042	a15400	mov	ax, word ptr [0x54]	false	-	-	460
"#), 0), "(s4:long,1280,199,true,2,s2:ne,1431,18)");
    check(4, s1a::long_cond(&instructions(r#"
1024	833e020500	cmp	word ptr [0x502], 0	false	-	-	105
1029	750b	jne	0x412	false	1042	-	265
1031	813e0005c700	cmp	word ptr [0x500], 0xc7	false	-	-	105
1037	7503	jne	0x412	false	1042	-	265
1039	e91000	jmp	0x422	false	1058	-	172
1042	a15400	mov	ax, word ptr [0x54]	false	-	-	460
"#), 0), "null");
}

#[test]
fn repeat_cond_near_end_shape() {
    check(0, s1a::repeat_cond_near_end(&instructions(r#"
272	833e50000a	cmp	0x50	false	-	-	105
277	7ee9	jle	0x100	false	256	-	263
288	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, top, len, jump)| (List(tests), top, len, jump)), "([(s3:mem,80,10,true,1,s3:jle,256,0)],256,7,false)");
    check(1, s1a::repeat_cond_near_end(&instructions(r#"
272	833e50000a	cmp	0x50	false	-	-	105
277	7ee9	jle	0x100	false	256	-	263
279	833e520014	cmp	0x52	false	-	-	105
284	75e2	jne	0x100	false	256	-	265
288	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, top, len, jump)| (List(tests), top, len, jump)), "([(s3:mem,80,10,true,1,s3:jle,256,0),(s3:mem,82,20,true,1,s3:jne,256,0)],256,14,false)");
    check(2, s1a::repeat_cond_near_end(&instructions(r#"
272	833e50000a	cmp	0x50	false	-	-	105
277	7ee9	jle	0x200	false	512	-	263
288	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, top, len, jump)| (List(tests), top, len, jump)), "null");
    check(3, s1a::repeat_cond_near_end(&instructions(r#"
272	833e50000a	cmp	0x50	false	-	-	105
277	7ee9	jle	0x100	false	256	-	263
279	833e520014	cmp	0x52	false	-	-	105
284	7e32	jle	0x50	false	80	-	263
288	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, top, len, jump)| (List(tests), top, len, jump)), "null");
    check(4, s1a::repeat_cond_near_end(&instructions(r#"
272	833e50000a	cmp	0x50	false	-	-	105
277	7ee9	jle	0x100	false	256	-	263
279	833e520014	cmp	0x52	false	-	-	105
284	75e2	jne	0x300	false	768	-	265
288	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, top, len, jump)| (List(tests), top, len, jump)), "([(s3:mem,80,10,true,1,s3:jle,256,0)],256,7,false)");
    check(5, s1a::repeat_cond_near_end(&instructions(r#"
272	803e50000a	cmp	byte	false	-	-	105
277	7ee9	jle	0x100	false	256	-	263
288	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, top, len, jump)| (List(tests), top, len, jump)), "([(s3:mem,80,10,true,0,s3:jle,256,0)],256,7,false)");
    check(6, s1a::repeat_cond_near_end(&instructions(r#"
368	833e50000a	cmp	0x50	false	-	-	105
373	7e89	jle	0x100	false	256	-	263
375	833e520014	cmp	0x52	false	-	-	105
380	7f03	jg	0x181	false	385	-	262
382	e97fff	jmp	0x100	false	256	-	172
385	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, top, len, jump)| (List(tests), top, len, jump)), "([(s3:mem,80,10,true,1,s3:jle,256,0),(s3:mem,82,20,true,1,s2:jg,385,0)],256,17,true)");
    check(7, s1a::repeat_cond_near_end(&instructions(r#"
368	833e50000a	cmp	0x50	false	-	-	105
373	7e89	jle	0x100	false	256	-	263
375	833e520014	cmp	0x52	false	-	-	105
380	7f03	jg	0x181	false	385	-	262
382	e97fff	jmp	0x100	false	256	-	172
385	833e54001e	cmp	0x54	false	-	-	105
390	7e78	jle	0x100	false	256	-	263
393	90	nop	nop	false	-	-	510
"#), 0).map(|(tests, top, len, jump)| (List(tests), top, len, jump)), "([(s3:mem,80,10,true,1,s3:jle,256,0),(s3:mem,82,20,true,1,s3:jle,256,0),(s3:mem,84,30,true,1,s3:jle,256,0)],256,24,false)");
}

#[test]
fn assign_variable_name_shapes() {
    check(0, s1a::assign_variable_call(&instructions(r#"
768	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	8dbef0fe	lea	di, [bp - 0x110]	false	-	-	332
778	16	push	ss	false	-	-	609
779	57	push	di	false	-	-	609
780	9a4905ae1b	lcall	x	true	-	7086:1353	170
"#), 0, &[(1353, "file_assign".into())].into()), "(-256,s2:ss,272,17)");
    check(1, s1a::assign_variable_call(&instructions(r#"
768	bf5000	mov	di, 0x50	false	-	-	460
771	1e	push	ds	false	-	-	609
772	57	push	di	false	-	-	609
773	8dbef0fe	lea	di, [bp - 0x110]	false	-	-	332
777	16	push	ss	false	-	-	609
778	57	push	di	false	-	-	609
779	9a4905ae1b	lcall	x	true	-	7086:1353	170
"#), 0, &[(1353, "file_assign".into())].into()), "(80,s2:ss,272,16)");
    check(2, s1a::assign_variable_call(&instructions(r#"
768	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf5001	mov	di, 0x150	false	-	-	460
777	1e	push	ds	false	-	-	609
778	57	push	di	false	-	-	609
779	9a4905ae1b	lcall	x	true	-	7086:1353	170
"#), 0, &[(1353, "file_assign".into())].into()), "(-256,s2:ds,336,16)");
    check(3, s1a::assign_variable_call(&instructions(r#"
768	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	bf5001	mov	di, 0x150	false	-	-	460
777	1e	push	ds	false	-	-	609
778	57	push	di	false	-	-	609
779	9a4905ae1b	lcall	x	true	-	7086:1353	170
"#), 0, &[(1353, "file_close".into())].into()), "null");
}

#[test]
fn open_close_frame_file_shapes() {
    check(0, s1a::reset_rewrite_call(&instructions(r#"
768	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	9acc05ae1b	lcall	rewrite	true	-	7086:1484	170
779	9af404ae1b	lcall	check	true	-	7086:1268	170
"#), 0, &[(1479, "file_open_reset".into()), (1484, "file_open_rewrite".into()), (1569, "file_close".into()), (1268, "io_check".into())].into()), "(-256,true,16)");
    check(1, s1a::reset_rewrite_call(&instructions(r#"
768	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	9ac705ae1b	lcall	reset	true	-	7086:1479	170
779	9af404ae1b	lcall	check	true	-	7086:1268	170
"#), 0, &[(1479, "file_open_reset".into()), (1484, "file_open_rewrite".into()), (1569, "file_close".into()), (1268, "io_check".into())].into()), "(-256,false,16)");
    check(2, s1a::close_call(&instructions(r#"
768	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
772	16	push	ss	false	-	-	609
773	57	push	di	false	-	-	609
774	9a2106ae1b	lcall	close	true	-	7086:1569	170
779	9af404ae1b	lcall	check	true	-	7086:1268	170
"#), 0, &[(1479, "file_open_reset".into()), (1484, "file_open_rewrite".into()), (1569, "file_close".into()), (1268, "io_check".into())].into()), "(-256,16)");
}

#[test]
fn delete_call_shapes() {
    check(0, deletion(&instructions(r#"
0	8dbedafe	lea	di, [bp - 0x126]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	b80100	mov	ax, 1	false	-	-	460
9	50	push	ax	false	-	-	609
10	b80300	mov	ax, 3	false	-	-	460
13	50	push	ax	false	-	-	609
14	9a120cae1b	lcall	0x1bae, 0xc12	false	-	7086:3090	170
"#), 0, &[(3090, "str_delete".into())].into()), "(s3:lea,294,s3:imm,1,s3:imm,3,19)");
    check(1, deletion(&instructions(r#"
0	bf5000	mov	di, 0x50	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	ffb6e0ff	push	word ptr [bp - 0x20]	false	-	-	609
9	8a46f0	mov	al, byte ptr [bp - 0x10]	false	-	-	460
12	30e4	xor	ah, ah	false	-	-	1503
14	50	push	ax	false	-	-	609
15	9a120cae1b	lcall	0x1bae, 0xc12	false	-	7086:3090	170
"#), 0, &[(3090, "str_delete".into())].into()), "(s3:mov,80,s5:local,32,s3:adj,(s5:local,16,0,s4:byte),20)");
    check(2, deletion(&instructions(r#"
0	bf0000	mov	di, 0	false	-	-	460
3	0e	push	cs	false	-	-	609
4	57	push	di	false	-	-	609
5	b80100	mov	ax, 1	false	-	-	460
8	50	push	ax	false	-	-	609
9	b80100	mov	ax, 1	false	-	-	460
12	50	push	ax	false	-	-	609
13	9a120cae1b	lcall	0x1bae, 0xc12	false	-	7086:3090	170
"#), 0, &[(3090, "str_delete".into())].into()), "null");
    check(3, deletion(&instructions(r#"
0	8dbedafe	lea	di, [bp - 0x126]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	b80100	mov	ax, 1	false	-	-	460
9	50	push	ax	false	-	-	609
10	b80300	mov	ax, 3	false	-	-	460
13	50	push	ax	false	-	-	609
14	9a120cae1b	lcall	0x1bae, 0xc12	false	-	7086:3090	170
"#), 0, &[(3090, "str_copy".into())].into()), "null");
}

#[test]
fn str_pair_cmp_shapes() {
    check(0, m1::str_operand_arm(&instructions(r#"
0	bf5000	mov	di, 0x50	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	bf6000	mov	di, 0x60	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9a5b0bae1b	lcall	0x1bae, 0xb5b	false	-	7086:2907	170
15	7503	jne	0x14	false	20	-	265
"#), 0).map(matcher_shapes::operand_with_len), "(s3:mov,80,3)");
    check(1, s1a::str_pair_cmp(&instructions(r#"
0	bf5000	mov	di, 0x50	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	bf6000	mov	di, 0x60	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9a5b0bae1b	lcall	0x1bae, 0xb5b	false	-	7086:2907	170
15	7503	jne	0x14	false	20	-	265
"#), 0, &[(2907, "str_eq".into())].into()).map(|(l, r, target, len, op)| (operand_pair(l), operand_pair(r), target, len, op)), "((s3:mov,80),(s3:mov,96),20,17,s1:=)");
    check(2, s1a::str_pair_cmp(&instructions(r#"
0	bf5000	mov	di, 0x50	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	bf6000	mov	di, 0x60	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9a5b0bae1b	lcall	0x1bae, 0xb5b	false	-	7086:2907	170
15	7403	je	0x14	false	20	-	260
"#), 0, &[(2907, "str_eq".into())].into()).map(|(l, r, target, len, op)| (operand_pair(l), operand_pair(r), target, len, op)), "((s3:mov,80),(s3:mov,96),20,17,s2:<>)");
    check(3, s1a::str_pair_cmp(&instructions(r#"
0	8dbedafe	lea	di, [bp - 0x126]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	8dbe00ff	lea	di, [bp - 0x100]	false	-	-	332
10	16	push	ss	false	-	-	609
11	57	push	di	false	-	-	609
12	9a5b0bae1b	lcall	0x1bae, 0xb5b	false	-	7086:2907	170
17	7503	jne	0x16	false	22	-	265
"#), 0, &[(2907, "str_eq".into())].into()).map(|(l, r, target, len, op)| (operand_pair(l), operand_pair(r), target, len, op)), "((s3:lea,294),(s3:lea,256),22,19,s1:=)");
    check(4, s1a::str_pair_cmp(&instructions(r#"
0	c47e04	les	di, ptr [bp + 4]	false	-	-	334
3	06	push	es	false	-	-	609
4	57	push	di	false	-	-	609
5	bf6000	mov	di, 0x60	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9a5b0bae1b	lcall	0x1bae, 0xb5b	false	-	7086:2907	170
15	7503	jne	0x14	false	20	-	265
"#), 0, &[(2907, "str_eq".into())].into()).map(|(l, r, target, len, op)| (operand_pair(l), operand_pair(r), target, len, op)), "((s3:ptr,4),(s3:mov,96),20,17,s1:=)");
    check(5, s1a::str_pair_cmp(&instructions(r#"
0	bf0000	mov	di, 0	false	-	-	460
3	0e	push	cs	false	-	-	609
4	57	push	di	false	-	-	609
5	bf6000	mov	di, 0x60	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9a5b0bae1b	lcall	0x1bae, 0xb5b	false	-	7086:2907	170
15	7503	jne	0x14	false	20	-	265
"#), 0, &[(2907, "str_eq".into())].into()).map(|(l, r, target, len, op)| (operand_pair(l), operand_pair(r), target, len, op)), "null");
    check(6, s1a::str_pair_cmp(&instructions(r#"
0	bf5000	mov	di, 0x50	false	-	-	460
3	1e	push	ds	false	-	-	609
4	57	push	di	false	-	-	609
5	bf6000	mov	di, 0x60	false	-	-	460
8	1e	push	ds	false	-	-	609
9	57	push	di	false	-	-	609
10	9a5b0bae1b	lcall	0x1bae, 0xb5b	false	-	7086:2907	170
15	7503	jne	0x14	false	20	-	265
"#), 0, &[(2907, "str_copy".into())].into()).map(|(l, r, target, len, op)| (operand_pair(l), operand_pair(r), target, len, op)), "null");
}

#[test]
fn str_idx_char_cmp_shapes() {
    check(0, s1a::str_idx_char_cmp(&instructions(r#"
0	a05001	mov	al, byte ptr [0x150]	false	-	-	460
3	30e4	xor	ah, ah	false	-	-	1503
5	8bf8	mov	di, ax	false	-	-	460
7	80bd50003b	cmp	byte ptr [di + 0x50], 0x3b	false	-	-	105
12	7502	jne	0x10	false	16	-	265
14	eb08	jmp	0x18	false	24	-	172
"#), 0, &[].into()), "(null,s3:var,(s6:global,336),s6:global,80,59,24,s1:=,16)");
    check(1, s1a::str_idx_char_cmp(&instructions(r#"
0	a05001	mov	al, byte ptr [0x150]	false	-	-	460
3	30e4	xor	ah, ah	false	-	-	1503
5	8bf8	mov	di, ax	false	-	-	460
7	80bd50003b	cmp	byte ptr [di + 0x50], 0x3b	false	-	-	105
12	7402	je	0x10	false	16	-	260
14	eb08	jmp	0x18	false	24	-	172
"#), 0, &[].into()), "(null,s3:var,(s6:global,336),s6:global,80,59,24,s2:<>,16)");
    check(2, s1a::str_idx_char_cmp(&instructions(r#"
0	8dbefefe	lea	di, [bp - 0x102]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bf5000	mov	di, 0x50	false	-	-	460
9	1e	push	ds	false	-	-	609
10	57	push	di	false	-	-	609
11	b80100	mov	ax, 1	false	-	-	460
14	50	push	ax	false	-	-	609
15	a05002	mov	al, byte ptr [0x250]	false	-	-	460
18	30e4	xor	ah, ah	false	-	-	1503
20	50	push	ax	false	-	-	609
21	9ad7040c00	lcall	0xc, 0x4d7	false	-	12:1239	170
26	5f	pop	di	false	-	-	585
27	07	pop	es	false	-	-	585
28	268a05	mov	al, byte ptr es:[di]	false	-	-	460
31	30e4	xor	ah, ah	false	-	-	1503
33	8bf8	mov	di, ax	false	-	-	460
35	80bd50013b	cmp	byte ptr [di + 0x150], 0x3b	false	-	-	105
40	7502	jne	0x2c	false	44	-	265
42	eb08	jmp	0x34	false	52	-	172
"#), 0, &[(1239, "str_copy_fn".into())].into()), "(258,s7:copylen,((s3:mov,80,5),(s3:imm,1,4,2),(s3:adj,(s6:global,592,0,s4:byte),6,3)),s6:global,336,59,52,s1:=,44)");
    check(3, s1a::str_idx_char_cmp(&instructions(r#"
0	a05001	mov	al, byte ptr [0x150]	false	-	-	460
3	30e4	xor	ah, ah	false	-	-	1503
5	8bf8	mov	di, ax	false	-	-	460
7	80bd50003b	cmp	byte ptr [di + 0x50], 0x3b	false	-	-	105
12	7505	jne	0x13	false	19	-	265
14	eb08	jmp	0x18	false	24	-	172
"#), 0, &[].into()), "null");
    check(4, s1a::str_idx_char_cmp(&instructions(r#"
0	8dbefefe	lea	di, [bp - 0x102]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	bf5000	mov	di, 0x50	false	-	-	460
9	1e	push	ds	false	-	-	609
10	57	push	di	false	-	-	609
11	b80100	mov	ax, 1	false	-	-	460
14	50	push	ax	false	-	-	609
15	a05002	mov	al, byte ptr [0x250]	false	-	-	460
18	30e4	xor	ah, ah	false	-	-	1503
20	50	push	ax	false	-	-	609
21	9ad7040c00	lcall	0xc, 0x4d7	false	-	12:1239	170
26	5f	pop	di	false	-	-	585
27	07	pop	es	false	-	-	585
28	268a05	mov	al, byte ptr es:[di]	false	-	-	460
31	30e4	xor	ah, ah	false	-	-	1503
33	8bf8	mov	di, ax	false	-	-	460
35	80bd50013b	cmp	byte ptr [di + 0x150], 0x3b	false	-	-	105
40	7502	jne	0x2c	false	44	-	265
42	eb08	jmp	0x34	false	52	-	172
"#), 0, &[(1239, "str_copy".into())].into()), "null");
}

#[test]
fn random_call_arg_shapes() {
    check(0, s1a::random_call_push(&instructions(r#"
0	b80900	mov	ax, 9	false	-	-	460
3	50	push	ax	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	50	push	ax	false	-	-	609
"#), 0, &[(4297, "random_limit".into())].into()), "(s3:imm,9,0,10)");
    check(1, s1a::random_call_push(&instructions(r#"
0	b80900	mov	ax, 9	false	-	-	460
3	50	push	ax	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	50	push	ax	false	-	-	609
"#), 0, &[].into()), "null");
    check(2, s1a::random_call_push(&instructions(r#"
0	50	push	ax	false	-	-	609
1	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
6	50	push	ax	false	-	-	609
"#), 0, &[(4297, "random_limit".into())].into()), "(s5:regax,0,0,7)");
    check(3, s1a::random_call_push(&instructions(r#"
0	b80a00	mov	ax, 0xa	false	-	-	460
3	50	push	ax	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	40	inc	ax	false	-	-	230
10	050300	add	ax, 3	false	-	-	8
13	50	push	ax	false	-	-	609
"#), 0, &[(4297, "random_limit".into())].into()), "(s3:imm,10,4,14)");
    check(4, s1a::random_call_push(&instructions(r#"
0	ff363412	push	word ptr [0x1234]	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	50	push	ax	false	-	-	609
"#), 0, &[(4297, "random_limit".into())].into()), "(s7:varpush,4660,0,10)");
    check(5, s1a::random_call_push(&instructions(r#"
0	b80900	mov	ax, 9	false	-	-	460
3	50	push	ax	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
"#), 0, &[(4297, "random_limit".into())].into()), "null");
}

#[test]
fn random_self_op_shapes() {
    check(0, s1a::random_byte_self_op(&instructions(r#"
0	b80f00	mov	ax, 0xf	false	-	-	460
3	50	push	ax	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	8bd0	mov	dx, ax	false	-	-	460
11	a03412	mov	al, byte ptr [0x1234]	false	-	-	460
14	30e4	xor	ah, ah	false	-	-	1503
16	03c2	add	ax, dx	false	-	-	8
18	a23412	mov	byte ptr [0x1234], al	false	-	-	460
"#), 0, &[(4297, "random_limit".into())].into()), "(s6:global,4660,15,s1:+,21)");
    check(1, s1a::random_byte_self_op(&instructions(r#"
0	b80f00	mov	ax, 0xf	false	-	-	460
3	50	push	ax	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	8bd0	mov	dx, ax	false	-	-	460
11	8a86fefe	mov	al, byte ptr [bp - 0x102]	false	-	-	460
15	30e4	xor	ah, ah	false	-	-	1503
17	2bc2	sub	ax, dx	false	-	-	715
19	8886fefe	mov	byte ptr [bp - 0x102], al	false	-	-	460
"#), 0, &[(4297, "random_limit".into())].into()), "(s5:local,258,15,s1:-,23)");
    check(2, s1a::random_int_self_op(&instructions(r#"
0	b80f00	mov	ax, 0xf	false	-	-	460
3	50	push	ax	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	31d2	xor	dx, dx	false	-	-	1503
11	8bc8	mov	cx, ax	false	-	-	460
13	8bda	mov	bx, dx	false	-	-	460
15	8b86fcfa	mov	ax, word ptr [bp - 0x504]	false	-	-	460
19	99	cdq		false	-	-	64
20	03c1	add	ax, cx	false	-	-	8
22	13d3	adc	dx, bx	false	-	-	6
24	8986fcfa	mov	word ptr [bp - 0x504], ax	false	-	-	460
"#), 0, &[(4297, "random_limit".into())].into()), "(s5:local,1284,15,s1:+,28)");
    check(3, s1a::random_byte_self_op(&instructions(r#"
0	b80f00	mov	ax, 0xf	false	-	-	460
3	50	push	ax	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	8bd0	mov	dx, ax	false	-	-	460
11	a03412	mov	al, byte ptr [0x1234]	false	-	-	460
14	30e4	xor	ah, ah	false	-	-	1503
16	03c2	add	ax, dx	false	-	-	8
18	a27856	mov	byte ptr [0x5678], al	false	-	-	460
"#), 0, &[(4297, "random_limit".into())].into()), "null");
    check(4, s1a::random_byte_self_op(&instructions(r#"
0	b80f00	mov	ax, 0xf	false	-	-	460
3	50	push	ax	false	-	-	609
4	9a00000000	lcall	0, 0	false	-	0:0	170
9	8bd0	mov	dx, ax	false	-	-	460
11	a03412	mov	al, byte ptr [0x1234]	false	-	-	460
14	30e4	xor	ah, ah	false	-	-	1503
16	03c2	add	ax, dx	false	-	-	8
18	a23412	mov	byte ptr [0x1234], al	false	-	-	460
"#), 0, &[(4297, "random_limit".into())].into()), "null");
}

#[test]
fn plaintable_io_shapes() {
    check(0, s1a::write_int_plaintable_call(&instructions(r#"
0	8dbefefd	lea	di, [bp - 0x202]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	8a86fffe	mov	al, byte ptr [bp - 0x101]	false	-	-	460
10	30e4	xor	ah, ah	false	-	-	1503
12	8bf8	mov	di, ax	false	-	-	460
14	d1e7	shl	di, 1	false	-	-	683
16	8b853237	mov	ax, word ptr [di + 0x3732]	false	-	-	460
20	99	cdq		false	-	-	64
21	52	push	dx	false	-	-	609
22	50	push	ax	false	-	-	609
23	31c0	xor	ax, ax	false	-	-	1503
25	50	push	ax	false	-	-	609
26	9aec09ae1b	lcall	0x1bae, 0x9ec	false	-	7086:2540	170
31	9a4008ae1b	lcall	0x1bae, 0x840	false	-	7086:2112	170
36	9af404ae1b	lcall	0x1bae, 0x4f4	false	-	7086:1268	170
"#), 0, &[(2540, "text_write_long".into()), (2112, "text_writeln".into()), (2048, "text_readln".into()), (2448, "text_read_int".into()), (1268, "io_check".into())].into()).map(|(file, part, flag, writeln, width, len)| (file, m1::table_part_val("table", part), flag, writeln, width, len)), "(-514,(s5:table,s5:local,257,0,2,14130),true,true,0,41)");
    check(1, s1a::read_int_plaintable_call(&instructions(r#"
0	8dbefefd	lea	di, [bp - 0x202]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	9a9009ae1b	lcall	0x1bae, 0x990	false	-	7086:2448	170
11	8bd0	mov	dx, ax	false	-	-	460
13	8a86fffe	mov	al, byte ptr [bp - 0x101]	false	-	-	460
17	30e4	xor	ah, ah	false	-	-	1503
19	8bf8	mov	di, ax	false	-	-	460
21	d1e7	shl	di, 1	false	-	-	683
23	89953237	mov	word ptr [di + 0x3732], dx	false	-	-	460
27	9a0008ae1b	lcall	0x1bae, 0x800	false	-	7086:2048	170
32	9af404ae1b	lcall	0x1bae, 0x4f4	false	-	7086:1268	170
"#), 0, &[(2540, "text_write_long".into()), (2112, "text_writeln".into()), (2048, "text_readln".into()), (2448, "text_read_int".into()), (1268, "io_check".into())].into()).map(|(file, part, readln, len)| (file, m1::table_part_val("table", part), readln, len)), "(-514,(s5:table,s5:local,257,0,2,14130),true,37)");
    check(2, s1a::read_int_plaintable_call(&instructions(r#"
0	8dbefefd	lea	di, [bp - 0x202]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	9a9009ae1b	lcall	0x1bae, 0x990	false	-	7086:2448	170
11	8bc8	mov	cx, ax	false	-	-	460
13	8a86fffe	mov	al, byte ptr [bp - 0x101]	false	-	-	460
17	30e4	xor	ah, ah	false	-	-	1503
19	8bf8	mov	di, ax	false	-	-	460
21	d1e7	shl	di, 1	false	-	-	683
23	89953237	mov	word ptr [di + 0x3732], dx	false	-	-	460
27	9a0008ae1b	lcall	0x1bae, 0x800	false	-	7086:2048	170
32	9af404ae1b	lcall	0x1bae, 0x4f4	false	-	7086:1268	170
"#), 0, &[(2540, "text_write_long".into()), (2112, "text_writeln".into()), (2048, "text_readln".into()), (2448, "text_read_int".into()), (1268, "io_check".into())].into()).map(|(file, part, readln, len)| (file, m1::table_part_val("table", part), readln, len)), "null");
    check(3, s1a::write_int_plaintable_call(&instructions(r#"
0	8dbefefd	lea	di, [bp - 0x202]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	8a86fffe	mov	al, byte ptr [bp - 0x101]	false	-	-	460
10	30e4	xor	ah, ah	false	-	-	1503
12	8bf8	mov	di, ax	false	-	-	460
14	d1e7	shl	di, 1	false	-	-	683
16	8b853237	mov	ax, word ptr [di + 0x3732]	false	-	-	460
20	52	push	dx	false	-	-	609
21	50	push	ax	false	-	-	609
22	31c0	xor	ax, ax	false	-	-	1503
24	50	push	ax	false	-	-	609
25	9aec09ae1b	lcall	0x1bae, 0x9ec	false	-	7086:2540	170
30	9a4008ae1b	lcall	0x1bae, 0x840	false	-	7086:2112	170
35	9af404ae1b	lcall	0x1bae, 0x4f4	false	-	7086:1268	170
"#), 0, &[(2540, "text_write_long".into()), (2112, "text_writeln".into()), (2048, "text_readln".into()), (2448, "text_read_int".into()), (1268, "io_check".into())].into()).map(|(file, part, flag, writeln, width, len)| (file, m1::table_part_val("table", part), flag, writeln, width, len)), "null");
    check(4, s1a::write_int_plaintable_call(&instructions(r#"
0	8dbefefd	lea	di, [bp - 0x202]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	8a86fffe	mov	al, byte ptr [bp - 0x101]	false	-	-	460
10	30e4	xor	ah, ah	false	-	-	1503
12	8bf8	mov	di, ax	false	-	-	460
14	d1e7	shl	di, 1	false	-	-	683
16	8b853237	mov	ax, word ptr [di + 0x3732]	false	-	-	460
20	99	cdq		false	-	-	64
21	52	push	dx	false	-	-	609
22	50	push	ax	false	-	-	609
23	31c0	xor	ax, ax	false	-	-	1503
25	50	push	ax	false	-	-	609
26	9a00000000	lcall	0, 0	false	-	0:0	170
31	9a4008ae1b	lcall	0x1bae, 0x840	false	-	7086:2112	170
36	9af404ae1b	lcall	0x1bae, 0x4f4	false	-	7086:1268	170
"#), 0, &[(2540, "text_write_long".into()), (2112, "text_writeln".into()), (2048, "text_readln".into()), (2448, "text_read_int".into()), (1268, "io_check".into())].into()).map(|(file, part, flag, writeln, width, len)| (file, m1::table_part_val("table", part), flag, writeln, width, len)), "null");
}

#[test]
fn then_body_admits_break_past_join() {
    check(0, s1a::check_then_body(&instructions(r#"
0	e80300	call	6	false	6	-	62
3	08c0	or	al, al	false	-	-	512
5	7404	je	0xb	false	11	-	260
7	90	nop		false	-	-	510
8	eb06	jmp	0x10	false	16	-	172
10	90	nop		false	-	-	510
11	90	nop		false	-	-	510
12	90	nop		false	-	-	510
13	90	nop		false	-	-	510
14	90	nop		false	-	-	510
15	90	nop		false	-	-	510
16	90	nop		false	-	-	510
"#), 0, 3, 11, 17, &[(0, 0), (3, 1), (5, 2), (7, 3), (8, 4), (10, 5), (11, 6), (12, 7), (13, 8), (14, 9), (15, 10), (16, 11)].into(), &[].into(), &[].into(), false, false), "null");
    check(1, s1a::check_then_body(&instructions(r#"
0	e80300	call	6	false	6	-	62
3	08c0	or	al, al	false	-	-	512
5	7404	je	0xb	false	11	-	260
7	90	nop		false	-	-	510
8	eb06	jmp	0x10	false	16	-	172
10	90	nop		false	-	-	510
11	90	nop		false	-	-	510
12	90	nop		false	-	-	510
13	90	nop		false	-	-	510
14	90	nop		false	-	-	510
15	90	nop		false	-	-	510
16	90	nop		false	-	-	510
"#), 0, 3, 11, 17, &[(0, 0), (3, 1), (5, 2), (7, 3), (8, 4), (10, 5), (11, 6), (12, 7), (13, 8), (14, 9), (15, 10), (16, 11)].into(), &[].into(), &[].into(), false, true), "(3,6)");
    check(2, s1a::check_then_body(&instructions(r#"
0	e80300	call	6	false	6	-	62
3	08c0	or	al, al	false	-	-	512
5	7404	je	0xb	false	11	-	260
7	90	nop		false	-	-	510
8	7406	je	0x10	false	16	-	260
10	90	nop		false	-	-	510
11	90	nop		false	-	-	510
12	90	nop		false	-	-	510
13	90	nop		false	-	-	510
14	90	nop		false	-	-	510
15	90	nop		false	-	-	510
16	90	nop		false	-	-	510
"#), 0, 3, 11, 17, &[(0, 0), (3, 1), (5, 2), (7, 3), (8, 4), (10, 5), (11, 6), (12, 7), (13, 8), (14, 9), (15, 10), (16, 11)].into(), &[].into(), &[].into(), false, true), "null");
    check(3, s1a::check_then_body(&instructions(r#"
0	e80300	call	6	false	6	-	62
3	08c0	or	al, al	false	-	-	512
5	7404	je	0xb	false	11	-	260
7	90	nop		false	-	-	510
8	ebf6	jmp	0	false	0	-	172
10	90	nop		false	-	-	510
11	90	nop		false	-	-	510
12	90	nop		false	-	-	510
13	90	nop		false	-	-	510
14	90	nop		false	-	-	510
15	90	nop		false	-	-	510
16	90	nop		false	-	-	510
"#), 0, 3, 11, 17, &[(0, 0), (3, 1), (5, 2), (7, 3), (8, 4), (10, 5), (11, 6), (12, 7), (13, 8), (14, 9), (15, 10), (16, 11)].into(), &[].into(), &[].into(), false, true), "null");
}

#[test]
fn bregz_zero_extend_parses() {
    check(0, s1a::bytefed_cond(&instructions(r#"
256	a05c02	mov	al, byte ptr [0x25c]	false	-	-	460
259	30e4	xor	ah, ah	false	-	-	1503
261	3b069e01	cmp	ax, word ptr [0x19e]	false	-	-	105
265	7606	jbe	0x111	false	273	-	256
"#), 0), "(s5:bregz,604,414,false,0,s3:jbe,273,11)");
    check(1, s1a::if_cond_text(("bregz".into(), 604, 414, false, 0, "jbe".into(), 273, 11), &[(604, ("B025C".into(), "byte".into())), (414, ("G019E".into(), "word".into()))].into(), ""), "s13:B025C > G019E");
    check(2, s1a::bytefed_cond(&instructions(r#"
256	a05c02	mov	al, byte ptr [0x25c]	false	-	-	460
259	30e4	xor	ah, ah	false	-	-	1503
261	3b069e01	cmp	ax, word ptr [0x19e]	false	-	-	105
265	7406	je	0x111	false	273	-	260
"#), 0), "(s5:bregz,604,414,false,0,s2:je,273,11)");
    check(3, s1a::if_cond_text(("bregz".into(), 604, 414, false, 0, "je".into(), 273, 11), &[(604, ("B025C".into(), "byte".into())), (414, ("G019E".into(), "word".into()))].into(), ""), "s14:B025C <> G019E");
    check(4, s1a::bytefed_cond(&instructions(r#"
256	a05c02	mov	al, byte ptr [0x25c]	false	-	-	460
259	30e4	xor	ah, ah	false	-	-	1503
261	3b069e01	cmp	ax, word ptr [0x19e]	false	-	-	105
265	7e06	jle	0x111	false	273	-	263
"#), 0), "(s5:bregz,604,414,false,0,s3:jle,273,11)");
    check(5, s1a::if_cond_text(("bregz".into(), 604, 414, false, 0, "jle".into(), 273, 11), &[(604, ("B025C".into(), "byte".into())), (414, ("G019E".into(), "integer".into()))].into(), ""), "s13:B025C > G019E");
    check(6, s1a::bytefed_cond(&instructions(r#"
256	a05c02	mov	al, byte ptr [0x25c]	false	-	-	460
259	30e4	xor	ah, ah	false	-	-	1503
261	3b069e01	cmp	ax, word ptr [0x19e]	false	-	-	105
265	7506	jne	0x111	false	273	-	265
"#), 0), "(s5:bregz,604,414,false,0,s3:jne,273,11)");
    check(7, s1a::if_cond_text(("bregz".into(), 604, 414, false, 0, "jne".into(), 273, 11), &[(604, ("B025C".into(), "byte".into())), (414, ("G019E".into(), "integer".into()))].into(), ""), "s13:B025C = G019E");
    check(8, s1a::if_cond_text(("bregz".into(), 604, 414, false, 0, "jbe".into(), 273, 11), &[(604, ("B025C".into(), "byte".into())), (414, ("G019E".into(), "integer".into()))].into(), ""), "null");
    check(9, s1a::if_cond_text(("bregz".into(), 604, 414, false, 0, "jle".into(), 273, 11), &[(604, ("B025C".into(), "byte".into())), (414, ("G019E".into(), "word".into()))].into(), ""), "null");
    check(10, s1a::if_cond_text(("bregz".into(), 604, 414, false, 0, "jne".into(), 273, 11), &[(604, ("B025C".into(), "shortint".into())), (414, ("G019E".into(), "integer".into()))].into(), ""), "null");
    check(11, s1a::bytefed_cond(&instructions(r#"
256	a05c02	mov	al, byte ptr [0x25c]	false	-	-	460
259	98	cwde		false	-	-	143
260	3b069e01	cmp	ax, word ptr [0x19e]	false	-	-	105
264	7e06	jle	0x110	false	272	-	263
"#), 0), "(s4:breg,604,414,false,0,s3:jle,272,10)");
}

#[test]
fn call_with_args_matches_push_then_call() {
    check(0, word_call(&instructions(r#"
0	b80100	mov	ax, 1	false	-	-	460
3	50	push	ax	false	-	-	609
4	bf4201	mov	di, 0x142	false	-	-	460
7	1e	push	ds	false	-	-	609
8	57	push	di	false	-	-	609
9	e80000	call	0x100	false	256	-	62
"#), 0, [256].into(), [(256, 6)].into(), None, false, None, 0), "(256,[(s4:word,1,0),(s3:far,2,2)],12)");
    check(1, word_call(&instructions(r#"
0	50	push	ax	false	-	-	609
1	e80000	call	0x100	false	256	-	62
"#), 0, [256].into(), [(256, 2)].into(), None, false, None, 0), "null");
    check(2, word_call(&instructions(r#"
0	b80100	mov	ax, 1	false	-	-	460
3	50	push	ax	false	-	-	609
4	bf4201	mov	di, 0x142	false	-	-	460
7	1e	push	ds	false	-	-	609
8	57	push	di	false	-	-	609
9	e80000	call	0x100	false	256	-	62
"#), 0, [512].into(), [(512, 6)].into(), None, false, None, 0), "null");
    check(3, word_call(&instructions(r#"
0	b80100	mov	ax, 1	false	-	-	460
3	50	push	ax	false	-	-	609
4	bf4201	mov	di, 0x142	false	-	-	460
7	1e	push	ds	false	-	-	609
8	57	push	di	false	-	-	609
9	e80000	call	0x100	false	256	-	62
"#), 0, [256].into(), [(256, 4)].into(), None, false, None, 0), "null");
}

#[test]
fn call_with_args_shapes_only_static_link_site() {
    check(0, word_call(&instructions(r#"
0	8b7e04	mov	di, word ptr [bp + 4]	false	-	-	460
3	81c70aeb	add	di, 0xeb0a	false	-	-	8
7	16	push	ss	false	-	-	609
8	57	push	di	false	-	-	609
9	8b7e04	mov	di, word ptr [bp + 4]	false	-	-	460
12	81c76ae6	add	di, 0xe66a	false	-	-	8
16	16	push	ss	false	-	-	609
17	57	push	di	false	-	-	609
18	6a01	push	1	false	-	-	609
20	55	push	bp	false	-	-	609
21	e80000	call	0x100	false	256	-	62
"#), 0, [256].into(), [(256, 12)].into(), None, true, None, 0), "(256,[(s3:far,2,0),(s3:far,2,4),(s4:word,1,8),(s4:word,1,9)],24)");
    check(1, word_call(&instructions(r#"
0	8b7e04	mov	di, word ptr [bp + 4]	false	-	-	460
3	81c70aeb	add	di, 0xeb0a	false	-	-	8
7	16	push	ss	false	-	-	609
8	57	push	di	false	-	-	609
9	8b7e04	mov	di, word ptr [bp + 4]	false	-	-	460
12	81c76ae6	add	di, 0xe66a	false	-	-	8
16	16	push	ss	false	-	-	609
17	57	push	di	false	-	-	609
18	6a01	push	1	false	-	-	609
20	55	push	bp	false	-	-	609
21	e80000	call	0x100	false	256	-	62
"#), 0, [256].into(), [(256, 12)].into(), None, false, None, 0), "null");
    check(2, word_call(&instructions(r#"
0	6a01	push	1	false	-	-	609
2	e80000	call	0x100	false	256	-	62
"#), 0, [256].into(), [(256, 2)].into(), None, true, None, 0), "(256,[(s4:word,1,0)],5)");
    check(3, word_call(&instructions(r#"
0	6a01	push	1	false	-	-	609
2	e80000	call	0x100	false	256	-	62
"#), 0, [256].into(), [(256, 2)].into(), None, false, None, 0), "null");
    check(4, word_call(&instructions(r#"
0	55	push	bp	false	-	-	609
1	e80000	call	0x100	false	256	-	62
"#), 0, [256].into(), [(256, 2)].into(), None, true, None, 0), "(256,[(s4:word,1,0)],4)");
    check(5, word_call(&instructions(r#"
0	55	push	bp	false	-	-	609
1	e80000	call	0x100	false	256	-	62
"#), 0, [256].into(), [(256, 2)].into(), None, false, None, 0), "null");
    check(6, word_call(&instructions(r#"
0	8b7e04	mov	di, word ptr [bp + 4]	false	-	-	460
3	81c60aeb	add	si, 0xeb0a	false	-	-	8
7	16	push	ss	false	-	-	609
8	57	push	di	false	-	-	609
9	e80000	call	0x100	false	256	-	62
"#), 0, [256].into(), [(256, 4)].into(), None, true, None, 0), "null");
}

#[test]
fn call_with_args_manual_far_and_lcall() {
    check(0, word_call(&instructions(r#"
0	8dbed2f8	lea	di, [bp - 0x72e]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	b80100	mov	ax, 1	false	-	-	460
9	50	push	ax	false	-	-	609
10	b002	mov	al, 2	false	-	-	460
12	50	push	ax	false	-	-	609
13	8dbed2f7	lea	di, [bp - 0x82e]	false	-	-	332
17	16	push	ss	false	-	-	609
18	57	push	di	false	-	-	609
19	0e	push	cs	false	-	-	609
20	e80000	call	0x1f34	false	7988	-	62
"#), 0, [7988].into(), [(7988, 12)].into(), None, false, None, 0), "(7988,[(s3:far,2,0),(s4:word,1,3),(s4:word,1,5),(s3:far,2,7)],23)");
    check(1, word_call(&instructions(r#"
0	8dbed2f8	lea	di, [bp - 0x72e]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	b80100	mov	ax, 1	false	-	-	460
9	50	push	ax	false	-	-	609
10	b002	mov	al, 2	false	-	-	460
12	50	push	ax	false	-	-	609
13	8dbed2f7	lea	di, [bp - 0x82e]	false	-	-	332
17	16	push	ss	false	-	-	609
18	57	push	di	false	-	-	609
19	9a341f570d	lcall	0xd57, 0x1f34	false	-	3415:7988	170
"#), 0, [7988].into(), [(7988, 12)].into(), Some(3415), false, None, 0), "(7988,[(s3:far,2,0),(s4:word,1,3),(s4:word,1,5),(s3:far,2,7)],24)");
    check(2, word_call(&instructions(r#"
0	8dbed2f8	lea	di, [bp - 0x72e]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	b80100	mov	ax, 1	false	-	-	460
9	50	push	ax	false	-	-	609
10	b002	mov	al, 2	false	-	-	460
12	50	push	ax	false	-	-	609
13	8dbed2f7	lea	di, [bp - 0x82e]	false	-	-	332
17	16	push	ss	false	-	-	609
18	57	push	di	false	-	-	609
19	9a341f570d	lcall	0xd57, 0x1f34	false	-	3415:7988	170
"#), 0, [7988].into(), [(7988, 12)].into(), None, false, None, 0), "null");
    check(3, word_call(&instructions(r#"
0	8dbed2f8	lea	di, [bp - 0x72e]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	b80100	mov	ax, 1	false	-	-	460
9	50	push	ax	false	-	-	609
10	b002	mov	al, 2	false	-	-	460
12	50	push	ax	false	-	-	609
13	8dbed2f7	lea	di, [bp - 0x82e]	false	-	-	332
17	16	push	ss	false	-	-	609
18	57	push	di	false	-	-	609
19	9a341f570d	lcall	0xd57, 0x1f34	false	-	3415:7988	170
"#), 0, [7988].into(), [(7988, 12)].into(), Some(5101), false, None, 0), "null");
    check(4, word_call(&instructions(r#"
0	8dbed2f8	lea	di, [bp - 0x72e]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	b80100	mov	ax, 1	false	-	-	460
9	50	push	ax	false	-	-	609
10	b002	mov	al, 2	false	-	-	460
12	50	push	ax	false	-	-	609
13	8dbed2f7	lea	di, [bp - 0x82e]	false	-	-	332
17	16	push	ss	false	-	-	609
18	57	push	di	false	-	-	609
19	0e	push	cs	false	-	-	609
20	e80000	call	0x1f34	false	7988	-	62
"#), 0, [7988].into(), [(7988, 10)].into(), None, false, None, 0), "null");
    check(5, word_call(&instructions(r#"
0	8dbed2f8	lea	di, [bp - 0x72e]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	b80100	mov	ax, 1	false	-	-	460
9	50	push	ax	false	-	-	609
10	b002	mov	al, 2	false	-	-	460
12	50	push	ax	false	-	-	609
13	8dbed2f7	lea	di, [bp - 0x82e]	false	-	-	332
17	16	push	ss	false	-	-	609
18	57	push	di	false	-	-	609
19	0e	push	cs	false	-	-	609
20	e80000	call	0x1f34	false	7988	-	62
"#), 0, [8192].into(), [(7988, 12)].into(), None, false, None, 0), "null");
    check(6, word_call(&instructions(r#"
0	8dbed2f8	lea	di, [bp - 0x72e]	false	-	-	332
4	16	push	ss	false	-	-	609
5	57	push	di	false	-	-	609
6	b80100	mov	ax, 1	false	-	-	460
9	50	push	ax	false	-	-	609
10	b002	mov	al, 2	false	-	-	460
12	50	push	ax	false	-	-	609
13	8dbed2f7	lea	di, [bp - 0x82e]	false	-	-	332
17	16	push	ss	false	-	-	609
18	57	push	di	false	-	-	609
19	0e	push	cs	false	-	-	609
20	b80300	mov	ax, 3	false	-	-	460
"#), 0, [7988].into(), [(7988, 12)].into(), None, false, None, 0), "null");
}

#[test]
fn random_frame_call_shape() {
    check(0, s1a::random_frame_call(&instructions(r#"
0	b86400	mov	ax, 0x64	false	-	-	460
3	50	push	ax	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	8946fc	mov	word ptr [bp - 4], ax	false	-	-	460
"#), 0, &[(4297, "random_limit".into())].into()), "(4,2,s3:imm,100,0,12)");
    check(1, s1a::random_frame_call(&instructions(r#"
0	b80a00	mov	ax, 0xa	false	-	-	460
3	50	push	ax	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	40	inc	ax	false	-	-	230
10	050300	add	ax, 3	false	-	-	8
13	8846fd	mov	byte ptr [bp - 3], al	false	-	-	460
"#), 0, &[(4297, "random_limit".into())].into()), "(3,1,s3:imm,10,4,16)");
    check(2, s1a::random_frame_call(&instructions(r#"
0	ffb60600	push	word ptr [bp + 6]	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	8946fe	mov	word ptr [bp - 2], ax	false	-	-	460
"#), 0, &[(4297, "random_limit".into())].into()), "(2,2,s5:local,6,0,12)");
    check(3, s1a::random_frame_call(&instructions(r#"
0	ff365400	push	word ptr [0x54]	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	898600ff	mov	word ptr [bp - 0x100], ax	false	-	-	460
"#), 0, &[(4297, "random_limit".into())].into()), "(256,2,s3:var,84,0,13)");
    check(4, s1a::random_frame_call(&instructions(r#"
0	b86400	mov	ax, 0x64	false	-	-	460
3	50	push	ax	false	-	-	609
4	9ac910ae1b	lcall	0x1bae, 0x10c9	false	-	7086:4297	170
9	8946fc	mov	word ptr [bp - 4], ax	false	-	-	460
"#), 0, &[(4297, "randomize".into())].into()), "null");
}

#[test]
fn lea_str_assign_frame_array_source() {
    check(0, m1::frame_array_arm(&instructions(r#"
1490	8a46fe	mov	al, byte ptr [bp - 2]	false	-	-	460
1493	30e4	xor	ah, ah	false	-	-	1503
1494	ba5100	mov	dx, 0x51	false	-	-	460
1497	f7e2	mul	dx	false	-	-	498
1499	8bf8	mov	di, ax	false	-	-	460
1501	8dbb51f9	lea	di, [bp + di - 0x6af]	false	-	-	332
1505	16	push	ss	false	-	-	609
1506	57	push	di	false	-	-	609
"#), 0), "(1711,81,(s5:local,2),6)");
    check(1, lea_assignment(&instructions(r#"
1490	8a46fe	mov	al, byte ptr [bp - 2]	false	-	-	460
1493	30e4	xor	ah, ah	false	-	-	1503
1494	ba5100	mov	dx, 0x51	false	-	-	460
1497	f7e2	mul	dx	false	-	-	498
1499	8bf8	mov	di, ax	false	-	-	460
1501	8dbb51f9	lea	di, [bp + di - 0x6af]	false	-	-	332
1505	16	push	ss	false	-	-	609
1506	57	push	di	false	-	-	609
1507	8dbeccfe	lea	di, [bp - 0x134]	false	-	-	332
1511	16	push	ss	false	-	-	609
1512	57	push	di	false	-	-	609
1513	b85000	mov	ax, 0x50	false	-	-	460
1516	50	push	ax	false	-	-	609
1517	9a840aae1b	lcall	0x1bae, 0xa84	true	-	7086:2692	170
"#), 0, &[(2692, "str_insert".into())].into()), "(s6:farray,(1711,81,(s5:local,2)),s3:lea,308,80,33)");
}

#[test]
fn table_element_source_assign_shape() {
    check(0, m1::str_table_arm(&instructions(r#"
33	b86800	mov	ax, 0x68	false	-	-	460
36	f7a6fefe	mul	word ptr [bp - 0x102]	false	-	-	498
40	8bf8	mov	di, ax	false	-	-	460
42	81c7e8ff	add	di, 0xffe8	false	-	-	8
46	1e	push	ds	false	-	-	609
47	57	push	di	false	-	-	609
"#), 0).map(|(part, len)| (m1::table_part_val("table", part), len)), "((s5:table,s5:local,258,0,104,65512),6)");
    check(1, lea_assignment(&instructions(r#"
27	8dbefefd	lea	di, [bp - 0x202]	false	-	-	332
31	16	push	ss	false	-	-	609
32	57	push	di	false	-	-	609
33	b86800	mov	ax, 0x68	false	-	-	460
36	f7a6fefe	mul	word ptr [bp - 0x102]	false	-	-	498
40	8bf8	mov	di, ax	false	-	-	460
42	81c7e8ff	add	di, 0xffe8	false	-	-	8
46	1e	push	ds	false	-	-	609
47	57	push	di	false	-	-	609
48	b8ff00	mov	ax, 0xff	false	-	-	460
51	50	push	ax	false	-	-	609
52	9a840aae1b	lcall	0x1bae, 0xa84	true	-	7086:2692	170
"#), 0, &[(2692, "str_insert".into())].into()), "(s3:lea,514,s5:table,(s5:table,s5:local,258,0,104,65512),255,30)");
}

#[test]
fn push_pop_acc_edges() {
    check(0, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 0), "true");
    check(1, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 3), "true");
    check(2, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), -4), "false");
    check(3, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), -4), "true");
    check(4, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), -3), "false");
    check(5, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), -3), "false");
    check(6, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), -2), "false");
    check(7, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), -2), "false");
    check(8, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), -1), "false");
    check(9, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), -1), "false");
    check(10, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 0), "false");
    check(11, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 1), "false");
    check(12, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 1), "false");
    check(13, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 2), "false");
    check(14, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 2), "false");
    check(15, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 3), "false");
    check(16, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 4), "false");
    check(17, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 4), "false");
    check(18, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 5), "false");
    check(19, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 5), "false");
    check(20, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 6), "false");
    check(21, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 6), "false");
    check(22, s1a::push_acc(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 7), "false");
    check(23, s1a::pop_arg(&instructions(r#"
0	52	mov		false	-	-	460
0	53	mov		false	-	-	460
0	50	mov		false	-	-	460
0	59	mov		false	-	-	460
0	5e	mov		false	-	-	460
0	5f	mov		false	-	-	460
0	90	mov		false	-	-	460
"#), 7), "false");
}

#[test]
fn bp_operands_edges() {
    let view = instructions(r#"
0	90	mov	ax, [bp-4]	false	-	-	460
0	90	mov	ax, [bp+0x10]	false	-	-	460
0	90	mov	ax, [bp + 8]	false	-	-	460
0	90	mov	ax, [bp+di]	false	-	-	460
0	90	mov	ax, [bp]	false	-	-	460
0	90	mov	byte ptr [bp-4], al	false	-	-	460
0	90	mov	ax, word ptr [bp-4]	false	-	-	460
0	90	mov	ax, dword ptr [bp-4]	false	-	-	460
0	90	lds	si, [bp-4]	false	-	-	328
0	90	mov	al, [bp-4]	false	-	-	460
0	90	mov	ax, bx	false	-	-	460
0	90	mov	[bp-4], [bp+6]	false	-	-	460
0	90	mov	ax, [bp-0x10]	false	-	-	460
0	90	mov	ax, [bp - 0X10]	false	-	-	460
"#);
    let expected = [
        "[(-4,2)]", "[(16,2)]", "[(8,2)]", "[]", "[]", "[(-4,1)]", "[(-4,2)]",
        "[(-4,4)]", "[(-4,4)]", "[(-4,1)]", "[]", "[(-4,2),(6,2)]", "[(-16,2)]", "[(0,2)]",
    ];
    assert_eq!(view.len(), expected.len());
    for (pos, expected) in expected.into_iter().enumerate() {
        let insn = tpdecomp_rs::span::at(&view, pos as i64);
        check(pos, List(s1a::bp_operands(insn.id, &insn.op_str)), expected);
    }
}

#[test]
fn adv_chain_edges() {
    check(0, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -2, 0), "-2");
    check(1, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -2, 1), "null");
    check(2, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -2, 2), "-1");
    check(3, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -2, 3), "0");
    check(4, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -2, 4), "1");
    check(5, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -2, 5), "null");
    check(6, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -1, 0), "-1");
    check(7, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -1, 1), "0");
    check(8, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -1, 2), "1");
    check(9, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -1, 3), "null");
    check(10, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -1, 4), "2");
    check(11, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), -1, 5), "3");
    check(12, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 0, 0), "0");
    check(13, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 0, 1), "1");
    check(14, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 0, 2), "null");
    check(15, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 0, 3), "2");
    check(16, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 0, 4), "3");
    check(17, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 0, 5), "null");
    check(18, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 1, 0), "1");
    check(19, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 1, 1), "null");
    check(20, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 1, 2), "2");
    check(21, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 1, 3), "3");
    check(22, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 1, 4), "null");
    check(23, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 1, 5), "null");
    check(24, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 2, 0), "2");
    check(25, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 2, 1), "3");
    check(26, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 2, 2), "null");
    check(27, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 2, 3), "null");
    check(28, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 2, 4), "null");
    check(29, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 2, 5), "null");
    check(30, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 3, 0), "3");
    check(31, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 3, 1), "null");
    check(32, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 3, 2), "null");
    check(33, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 3, 3), "null");
    check(34, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 3, 4), "null");
    check(35, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 3, 5), "null");
    check(36, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 4, 0), "4");
    check(37, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 4, 1), "null");
    check(38, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 4, 2), "null");
    check(39, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 4, 3), "null");
    check(40, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 4, 4), "null");
    check(41, tpdecomp_rs::m1::adv_chain(&instructions(r#"
0	90	mov		false	-	-	460
0	9090	mov		false	-	-	460
0	40	mov		false	-	-	460
"#), 4, 5), "null");
}

#[test]
fn data_symbol_text_edges() {
    check(0, s1a::data_symbol_text(&instructions(r#"
256	b83401	mov		false	-	-	460
"#)[0], "mov ax, 134h", &[(257, 308)].into(), &[(308, "Foo".into())].into()), "s18:mov ax, offset Foo");
    check(1, s1a::data_symbol_text(&instructions(r#"
256	8b063401	mov		false	-	-	460
"#)[0], "mov ax, [134h]", &[(258, 308)].into(), &[(308, "Foo".into())].into()), "s13:mov ax, [Foo]");
    check(2, s1a::data_symbol_text(&instructions(r#"
256	c70634010000	mov		false	-	-	460
"#)[0], "mov [134h], 0", &[(260, 308)].into(), &[(308, "Foo".into())].into()), "s13:mov [134h], 0");
    check(3, s1a::data_symbol_text(&instructions(r#"
256	b83401	mov		false	-	-	460
"#)[0], "mov ax, 134h", &[].into(), &[].into()), "s12:mov ax, 134h");
    check(4, s1a::data_symbol_text(&instructions(r#"
256	b83401	mov		false	-	-	460
"#)[0], "mov ax, 134h\n", &[(257, 308)].into(), &[(308, "Foo".into())].into()), "s18:mov ax, offset Foo");
    check(5, s1a::data_symbol_text(&instructions(r#"
256	b83401	mov		false	-	-	460
"#)[0], "x, 1h\nmov ax, 134h", &[(257, 308)].into(), &[(308, "Foo".into())].into()), "s24:x, 1h\nmov ax, offset Foo");
    check(6, s1a::data_symbol_text(&instructions(r#"
256	b83401	mov		false	-	-	460
"#)[0], "mov ax, 134h", &[(257, 308)].into(), &[(308, "F$o".into())].into()), "s18:mov ax, offset F$o");
    check(7, s1a::data_symbol_text(&instructions(r#"
256	b834	mov		false	-	-	460
"#)[0], "mov ax, 34h", &[(256, 52)].into(), &[(52, "Foo".into())].into()), "s11:mov ax, 34h");
    check(8, s1a::data_symbol_text(&instructions(r#"
256		mov		false	-	-	460
"#)[0], "mov ax, 0", &[(254, 0)].into(), &[(0, "Z".into())].into()), "s9:mov ax, 0");
}

#[test]
fn read_frame_array_call_edges() {
    check(0, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 0, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "(308,16,4,(s6:global,580),32,42)");
    check(1, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), -1, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(2, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 1, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(3, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 2, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(4, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 3, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(5, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 4, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(6, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 5, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(7, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 6, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(8, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 7, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(9, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 8, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(10, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 9, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(11, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 10, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(12, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 11, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(13, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 12, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(14, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 13, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(15, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 14, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(16, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 15, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
    check(17, s1a::read_frame_array_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	a04402	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	8dbbf0ff	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b82000	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 16, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into(), &vec!["text_read_str".into(), "text_readln".into(), "io_check".into()]), "null");
}

#[test]
fn read_local_call_edges() {
    check(0, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), 0, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "(308,8,255,24)");
    check(1, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), -1, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "null");
    check(2, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), 1, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "null");
    check(3, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), 2, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "null");
    check(4, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), 3, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "null");
    check(5, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), 4, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "null");
    check(6, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), 5, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "null");
    check(7, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), 6, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "null");
    check(8, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), 7, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "null");
    check(9, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), 8, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "null");
    check(10, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), 9, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "null");
    check(11, s1a::read_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
"#), 10, &[(512, "text_read_str".into()), (513, "io_check".into())].into(), &vec!["text_read_str".into(), "io_check".into()]), "null");
}

#[test]
fn check_then_body_battery() {
    check(0, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[].into(), &[].into(), false, false), "(2,3)");
    check(1, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	90	nop		false	-	-	510
"#), 0, 2, 272, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[].into(), &[].into(), false, false), "(2,4)");
    check(2, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	90	nop		false	-	-	510
"#), 0, 2, 265, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[].into(), &[].into(), false, false), "null");
    check(3, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	90	nop		false	-	-	510
"#), 0, 2, 259, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[].into(), &[].into(), false, false), "null");
    check(4, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	7510	jne		false	264	-	265
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[].into(), &[(264, vec![261])].into(), false, false), "(2,3)");
    check(5, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	7510	jne		false	512	-	265
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[].into(), &[].into(), false, false), "null");
    check(6, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	7510	jne		false	272	-	265
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[].into(), &[].into(), false, false), "null");
    check(7, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	7510	jne		false	272	-	265
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[].into(), &[].into(), true, false), "(2,3)");
    check(8, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	7510	jmp		false	512	-	172
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[].into(), &[].into(), false, true), "(2,3)");
    check(9, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	7510	jne		false	512	-	265
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[].into(), &[].into(), false, true), "null");
    check(10, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	7510	call		false	512	-	62
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[].into(), &[].into(), false, false), "(2,3)");
    check(11, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[261].into(), &[(261, vec![259])].into(), false, false), "(2,3)");
    check(12, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[261].into(), &[(261, vec![80])].into(), false, false), "null");
    check(13, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[261].into(), &[(261, vec![264])].into(), false, false), "null");
    check(14, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[259].into(), &[(259, vec![256])].into(), false, false), "(2,3)");
    check(15, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	90	nop		false	-	-	510
"#), 0, 2, 264, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[259].into(), &[(259, vec![80])].into(), false, false), "null");
    check(16, s1a::check_then_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	90	nop		false	-	-	510
"#), 0, 2, 272, 272, &[(256, 0), (259, 1), (261, 2), (264, 3)].into(), &[261].into(), &[(261, vec![512])].into(), false, false), "(2,4)");
}

#[test]
fn read_local_wrappers_edges() {
    check(0, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 0, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "(308,8,255,29)");
    check(1, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 0, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "(308,8,255,29)");
    check(2, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), -1, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(3, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 1, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(4, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 2, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(5, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 3, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(6, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 4, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(7, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 5, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(8, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 6, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(9, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 7, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(10, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 8, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(11, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 9, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(12, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 10, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(13, s1a::readln_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:513	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 11, &[(512, "text_read_str".into()), (513, "text_readln".into()), (514, "io_check".into())].into()), "null");
    check(14, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), -1, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
    check(15, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 1, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
    check(16, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 2, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
    check(17, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 3, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
    check(18, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 4, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
    check(19, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 5, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
    check(20, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 6, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
    check(21, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 7, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
    check(22, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 8, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
    check(23, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 9, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
    check(24, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 10, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
    check(25, s1a::read_str_local_call(&instructions(r#"
0	bf3401	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	8d7ef8	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	b8ff00	mov		false	-	-	460
0	50	push		false	-	-	609
0	9a00200030	lcall		false	-	12288:512	170
0	9a00200030	lcall		false	-	12288:515	170
0	9a00200030	lcall		false	-	12288:514	170
"#), 11, &[(512, "text_read_str".into()), (515, "text_write_close".into()), (514, "io_check".into())].into()), "null");
}

#[test]
fn check_then_else_body_battery() {
    check(0, s1a::check_then_else_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	eb04	jmp		false	272	-	172
266	90	nop		false	-	-	510
272	90	nop		false	-	-	510
"#), 0, 2, 266, 288, &[(256, 0), (259, 1), (261, 2), (264, 3), (266, 4), (272, 5)].into(), &[].into(), &[].into(), false), "(2,3,4,5)");
    check(1, s1a::check_then_else_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	eb04	jmp		false	272	-	172
266	90	nop		false	-	-	510
272	90	nop		false	-	-	510
"#), 0, 2, 266, 272, &[(256, 0), (259, 1), (261, 2), (264, 3), (266, 4), (272, 5)].into(), &[].into(), &[].into(), false), "(2,3,4,6)");
    check(2, s1a::check_then_else_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	eb04	jmp		false	272	-	172
266	90	nop		false	-	-	510
272	90	nop		false	-	-	510
"#), 0, 3, 266, 288, &[(256, 0), (259, 1), (261, 2), (264, 3), (266, 4), (272, 5)].into(), &[].into(), &[].into(), false), "null");
    check(3, s1a::check_then_else_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	eb04	jmp		false	272	-	172
266	90	nop		false	-	-	510
272	90	nop		false	-	-	510
"#), 0, 2, 267, 288, &[(256, 0), (259, 1), (261, 2), (264, 3), (266, 4), (272, 5)].into(), &[].into(), &[].into(), false), "null");
    check(4, s1a::check_then_else_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	eb04	jmp		false	272	-	172
266	7510	jne		false	512	-	265
272	90	nop		false	-	-	510
"#), 0, 2, 266, 288, &[(256, 0), (259, 1), (261, 2), (264, 3), (266, 4), (272, 5)].into(), &[].into(), &[].into(), false), "null");
    check(5, s1a::check_then_else_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	eb04	jmp		false	272	-	172
266	7510	jne		false	288	-	265
272	90	nop		false	-	-	510
"#), 0, 2, 266, 288, &[(256, 0), (259, 1), (261, 2), (264, 3), (266, 4), (272, 5)].into(), &[].into(), &[].into(), false), "null");
    check(6, s1a::check_then_else_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	eb04	jmp		false	272	-	172
266	7510	jne		false	288	-	265
272	90	nop		false	-	-	510
"#), 0, 2, 266, 288, &[(256, 0), (259, 1), (261, 2), (264, 3), (266, 4), (272, 5)].into(), &[].into(), &[].into(), true), "(2,3,4,5)");
    check(7, s1a::check_then_else_body(&instructions(r#"
256	90	nop		false	-	-	510
259	90	nop		false	-	-	510
261	90	nop		false	-	-	510
264	eb04	jmp		false	272	-	172
266	90	nop		false	-	-	510
272	90	nop		false	-	-	510
"#), 0, 2, 266, 288, &[(256, 0), (259, 1), (261, 2), (264, 3), (266, 4), (272, 5)].into(), &[264].into(), &[(264, vec![80])].into(), false), "null");
}

#[test]
fn sweep_table_uses_edges() {
    check(0, List(s1a::sweep_table_uses(&instructions(r#"

"#), Some("u1".into()))), "[]");
    check(1, List(s1a::sweep_table_uses(&instructions(r#"
0	a03401	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	81c71000	add		false	-	-	8
"#), Some("u1".into()))), "[((s2:u1,s6:global,308),4,16,6)]");
    check(2, List(s1a::sweep_table_uses(&instructions(r#"

"#), None)), "[]");
    check(3, List(s1a::sweep_table_uses(&instructions(r#"
0	a03401	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	ba0400	mov		false	-	-	460
0	f7e2	mul		false	-	-	498
0	8bf8	mov		false	-	-	460
0	81c71000	add		false	-	-	8
"#), None)), "[((null,s6:global,308),4,16,6)]");
    check(4, List(s1a::sweep_table_uses(&instructions(r#"
0	a13401	mov		false	-	-	460
0	d1e7	shl		false	-	-	683
0	83c710	add		false	-	-	8
"#), None)), "[]");
    check(5, List(s1a::sweep_table_uses(&instructions(r#"
0	a13401	mov		false	-	-	460
0	d1e7	shl		false	-	-	683
0	83c710	add		false	-	-	8
"#), Some("u1".into()))), "[]");
    check(6, List(s1a::sweep_table_uses(&instructions(r#"
0	90	nop		false	-	-	510
"#), None)), "[]");
    check(7, List(s1a::sweep_table_uses(&instructions(r#"
0	90	nop		false	-	-	510
"#), Some("u1".into()))), "[]");
}

#[test]
fn sweep_table_bounds_edges() {
    check(0, bounds(s1a::sweep_table_bounds(&instructions(r#"
0	833e44010a	cmp		false	-	-	105
0	7403	je		false	80	-	260
"#), Some("u1".into()))), "[((s2:u1,s6:global,324),10)]");
    check(1, bounds(s1a::sweep_table_bounds(&instructions(r#"

"#), Some("u1".into()))), "[]");
    check(2, bounds(s1a::sweep_table_bounds(&instructions(r#"

"#), None)), "[]");
    check(3, bounds(s1a::sweep_table_bounds(&instructions(r#"
0	833e44010a	cmp		false	-	-	105
0	7403	je		false	80	-	260
"#), None)), "[((null,s6:global,324),10)]");
}

#[test]
fn sweep_byte_uses_edges() {
    check(0, List(s1a::sweep_byte_uses(&instructions(r#"
0	a03401	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	8bf8	mov		false	-	-	460
0	80bd10000a	cmp		false	-	-	105
"#), Some("u1".into()))), "[((s2:u1,s6:global,308),16,3,s4:byte)]");
    check(1, List(s1a::sweep_byte_uses(&instructions(r#"

"#), Some("u1".into()))), "[]");
    check(2, List(s1a::sweep_byte_uses(&instructions(r#"

"#), None)), "[]");
    check(3, List(s1a::sweep_byte_uses(&instructions(r#"
0	a03401	mov		false	-	-	460
0	30e4	xor		false	-	-	1503
0	8bf8	mov		false	-	-	460
0	80bd10000a	cmp		false	-	-	105
"#), None)), "[((null,s6:global,308),16,3,s4:byte)]");
}

#[test]
fn computed_value_battery() {
    check(0, s1a::computed_value(&instructions(r#"
0	a13401	mov		false	-	-	460
0	d1e0	mov		false	-	-	460
"#)), "(s3:shl,308)");
    check(1, s1a::computed_value(&instructions(r#"
0	a13401	mov		false	-	-	460
0	2d0a00	mov		false	-	-	460
"#)), "(s3:sub,(s3:mem,308),(s3:imm,10))");
    check(2, s1a::computed_value(&instructions(r#"
0	a13401	mov		false	-	-	460
0	050a00	mov		false	-	-	460
"#)), "(s3:add,(s3:mem,308),(s3:imm,10))");
    check(3, s1a::computed_value(&instructions(r#"
0	b80500	mov		false	-	-	460
0	050a00	mov		false	-	-	460
"#)), "null");
    check(4, s1a::computed_value(&instructions(r#"
0	b80500	mov		false	-	-	460
0	f7264402	mov		false	-	-	460
"#)), "(s4:div1,(s3:imm,5),(s3:mem,580))");
    check(5, s1a::computed_value(&instructions(r#"
0	a13401	mov		false	-	-	460
0	d1e0	mov		false	-	-	460
0	d1e0	mov		false	-	-	460
"#)), "(s4:shl4,308)");
    check(6, s1a::computed_value(&instructions(r#"
0	a13401	mov		false	-	-	460
0	40	mov		false	-	-	460
0	40	mov		false	-	-	460
"#)), "(s4:inc2,308)");
    check(7, s1a::computed_value(&instructions(r#"
0	a03401	mov		false	-	-	460
0	98	mov		false	-	-	460
0	2d0a00	mov		false	-	-	460
"#)), "(s3:sub,(s4:byte,308),(s3:imm,10))");
    check(8, s1a::computed_value(&instructions(r#"
0	a13401	mov		false	-	-	460
0	2b064402	mov		false	-	-	460
0	ba0400	mov		false	-	-	460
0	f7e2	mov		false	-	-	460
"#)), "(s3:mul,(s3:mem,308),(s3:mem,580),4)");
    check(9, s1a::computed_value(&instructions(r#"
0	a13401	mov		false	-	-	460
0	050a00	mov		false	-	-	460
0	d1e0	mov		false	-	-	460
0	d1e0	mov		false	-	-	460
"#)), "(s4:add4,(s3:mem,308),(s3:imm,10))");
    check(10, s1a::computed_value(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	mov		false	-	-	460
0	b90600	mov		false	-	-	460
0	f7f9	mov		false	-	-	460
"#)), "(s3:div,(s3:mem,308),(s3:imm,6))");
    check(11, s1a::computed_value(&instructions(r#"
0	a03401	mov		false	-	-	460
0	98	mov		false	-	-	460
0	8bd0	mov		false	-	-	460
0	b82000	mov		false	-	-	460
0	2b064402	mov		false	-	-	460
0	03c2	mov		false	-	-	460
"#)), "(s5:dxsub,(s4:byte,308),(s3:imm,32),(s3:mem,580))");
    check(12, s1a::computed_value(&instructions(r#"
0	a03401	mov		false	-	-	460
0	98	mov		false	-	-	460
0	d1e0	mov		false	-	-	460
0	8bd0	mov		false	-	-	460
0	b82000	mov		false	-	-	460
0	2b064402	mov		false	-	-	460
0	03c2	mov		false	-	-	460
"#)), "(s5:dxshl,(s4:byte,308),(s3:imm,32),(s3:mem,580))");
    check(13, s1a::computed_value(&instructions(r#"
0	90	mov		false	-	-	460
"#)), "null");
    check(14, s1a::computed_value(&instructions(r#"
0	a13401	mov		true	-	-	460
0	d1e0	mov		false	-	-	460
"#)), "null");
}

#[test]
fn long_expr_chain_edges() {
    check(0, s1a::long_expr_chain(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	8bc8	mov		false	-	-	460
0	8bda	mov		false	-	-	460
0	a14402	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	03c1	add		false	-	-	8
0	13d3	adc		false	-	-	6
0	a35403	mov		false	-	-	460
"#), 0, &[].into(), None), "(852,(s3:bin,s1:+,(s3:mem,580,s0:,0,s3:cwd),(s3:mem,308,s0:,0,s3:cwd)),19)");
    check(1, s1a::long_expr_chain(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	8bc8	mov		false	-	-	460
0	8bda	mov		false	-	-	460
0	a14402	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	03c1	add		false	-	-	8
0	13d3	adc		false	-	-	6
0	a35403	mov		false	-	-	460
"#), -1, &[].into(), None), "null");
    check(2, s1a::long_expr_chain(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	8bc8	mov		false	-	-	460
0	8bda	mov		false	-	-	460
0	a14402	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	03c1	add		false	-	-	8
0	13d3	adc		false	-	-	6
0	a35403	mov		false	-	-	460
"#), 1, &[].into(), None), "null");
    check(3, s1a::long_expr_chain(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	8bc8	mov		false	-	-	460
0	8bda	mov		false	-	-	460
0	a14402	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	03c1	add		false	-	-	8
0	13d3	adc		false	-	-	6
0	a35403	mov		false	-	-	460
"#), 2, &[].into(), None), "null");
    check(4, s1a::long_expr_chain(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	8bc8	mov		false	-	-	460
0	8bda	mov		false	-	-	460
0	a14402	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	03c1	add		false	-	-	8
0	13d3	adc		false	-	-	6
0	a35403	mov		false	-	-	460
"#), 3, &[].into(), None), "null");
    check(5, s1a::long_expr_chain(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	8bc8	mov		false	-	-	460
0	8bda	mov		false	-	-	460
0	a14402	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	03c1	add		false	-	-	8
0	13d3	adc		false	-	-	6
0	a35403	mov		false	-	-	460
"#), 4, &[].into(), None), "null");
    check(6, s1a::long_expr_chain(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	8bc8	mov		false	-	-	460
0	8bda	mov		false	-	-	460
0	a14402	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	03c1	add		false	-	-	8
0	13d3	adc		false	-	-	6
0	a35403	mov		false	-	-	460
"#), 5, &[].into(), None), "null");
    check(7, s1a::long_expr_chain(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	8bc8	mov		false	-	-	460
0	8bda	mov		false	-	-	460
0	a14402	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	03c1	add		false	-	-	8
0	13d3	adc		false	-	-	6
0	a35403	mov		false	-	-	460
"#), 6, &[].into(), None), "null");
    check(8, s1a::long_expr_chain(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	8bc8	mov		false	-	-	460
0	8bda	mov		false	-	-	460
0	a14402	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	03c1	add		false	-	-	8
0	13d3	adc		false	-	-	6
0	a35403	mov		false	-	-	460
"#), 7, &[].into(), None), "null");
    check(9, s1a::long_expr_chain(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	8bc8	mov		false	-	-	460
0	8bda	mov		false	-	-	460
0	a14402	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	03c1	add		false	-	-	8
0	13d3	adc		false	-	-	6
0	a35403	mov		false	-	-	460
"#), 8, &[].into(), None), "null");
    check(10, s1a::long_expr_chain(&instructions(r#"
0	a13401	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	8bc8	mov		false	-	-	460
0	8bda	mov		false	-	-	460
0	a14402	mov		false	-	-	460
0	99	cdq		false	-	-	64
0	03c1	add		false	-	-	8
0	13d3	adc		false	-	-	6
0	a35403	mov		false	-	-	460
"#), 9, &[].into(), None), "null");
}

#[test]
fn call_with_args_edges() {
    check(0, word_call(&instructions(r#"
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	bf4201	mov		false	-	-	460
0	1e	push	ds	false	-	-	609
0	57	push	di	false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	d1e7	mov		false	-	-	460
0	81c73412	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	ba0600	mov		false	-	-	460
0	f7e2	mov		false	-	-	460
0	8bf8	mov		false	-	-	460
0	8dbb00f0	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov	ax, 0x1	false	-	-	460
0	99	mov		false	-	-	460
0	52	push		false	-	-	609
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	ff363412	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	0e	push		false	-	-	609
0	e80010	call		false	256	-	62
"#), 0, [256].into(), [(256, 2)].into(), None, false, None, 0), "(256,[(s4:word,1,0)],7)");
    check(1, word_call(&instructions(r#"
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	bf4201	mov		false	-	-	460
0	1e	push	ds	false	-	-	609
0	57	push	di	false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	d1e7	mov		false	-	-	460
0	81c73412	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	ba0600	mov		false	-	-	460
0	f7e2	mov		false	-	-	460
0	8bf8	mov		false	-	-	460
0	8dbb00f0	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov	ax, 0x1	false	-	-	460
0	99	mov		false	-	-	460
0	52	push		false	-	-	609
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	ff363412	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	0e	push		false	-	-	609
0	e80010	call		false	256	-	62
"#), 3, [256].into(), [(256, 4)].into(), None, false, None, 0), "(256,[(s3:far,2,3)],8)");
    check(2, word_call(&instructions(r#"
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	bf4201	mov		false	-	-	460
0	1e	push	ds	false	-	-	609
0	57	push	di	false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	d1e7	mov		false	-	-	460
0	81c73412	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	ba0600	mov		false	-	-	460
0	f7e2	mov		false	-	-	460
0	8bf8	mov		false	-	-	460
0	8dbb00f0	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov	ax, 0x1	false	-	-	460
0	99	mov		false	-	-	460
0	52	push		false	-	-	609
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	ff363412	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	0e	push		false	-	-	609
0	e80010	call		false	256	-	62
"#), 7, [256].into(), [(256, 4)].into(), None, false, None, 0), "(256,[(s5:table,2,7)],14)");
    check(3, word_call(&instructions(r#"
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	bf4201	mov		false	-	-	460
0	1e	push	ds	false	-	-	609
0	57	push	di	false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	d1e7	mov		false	-	-	460
0	81c73412	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	ba0600	mov		false	-	-	460
0	f7e2	mov		false	-	-	460
0	8bf8	mov		false	-	-	460
0	8dbb00f0	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov	ax, 0x1	false	-	-	460
0	99	mov		false	-	-	460
0	52	push		false	-	-	609
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	ff363412	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	0e	push		false	-	-	609
0	e80010	call		false	256	-	62
"#), 13, [256].into(), [(256, 4)].into(), None, false, None, 0), "(256,[(s5:frame,2,13)],19)");
    check(4, word_call(&instructions(r#"
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	bf4201	mov		false	-	-	460
0	1e	push	ds	false	-	-	609
0	57	push	di	false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	d1e7	mov		false	-	-	460
0	81c73412	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	ba0600	mov		false	-	-	460
0	f7e2	mov		false	-	-	460
0	8bf8	mov		false	-	-	460
0	8dbb00f0	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov	ax, 0x1	false	-	-	460
0	99	mov		false	-	-	460
0	52	push		false	-	-	609
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	ff363412	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	0e	push		false	-	-	609
0	e80010	call		false	256	-	62
"#), 21, [256].into(), [(256, 4)].into(), None, false, None, 0), "(256,[(s4:long,2,21)],9)");
    check(5, word_call(&instructions(r#"
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	bf4201	mov		false	-	-	460
0	1e	push	ds	false	-	-	609
0	57	push	di	false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	d1e7	mov		false	-	-	460
0	81c73412	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	ba0600	mov		false	-	-	460
0	f7e2	mov		false	-	-	460
0	8bf8	mov		false	-	-	460
0	8dbb00f0	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov	ax, 0x1	false	-	-	460
0	99	mov		false	-	-	460
0	52	push		false	-	-	609
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	ff363412	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	0e	push		false	-	-	609
0	e80010	call		false	256	-	62
"#), 26, [256].into(), [(256, 2)].into(), None, false, None, 0), "(256,[(s4:word,1,26)],7)");
    check(6, word_call(&instructions(r#"
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	bf4201	mov		false	-	-	460
0	1e	push	ds	false	-	-	609
0	57	push	di	false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	d1e7	mov		false	-	-	460
0	81c73412	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	ba0600	mov		false	-	-	460
0	f7e2	mov		false	-	-	460
0	8bf8	mov		false	-	-	460
0	8dbb00f0	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov	ax, 0x1	false	-	-	460
0	99	mov		false	-	-	460
0	52	push		false	-	-	609
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	ff363412	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	0e	push		false	-	-	609
0	e80010	call		false	256	-	62
"#), 28, [256].into(), [(256, 2)].into(), None, false, None, 0), "(256,[(s4:word,1,28)],8)");
    check(7, word_call(&instructions(r#"
0	e80010	call		false	256	-	62
"#), 0, [256].into(), [(256, 2)].into(), None, false, None, 2), "(256,[],3)");
    check(8, word_call(&instructions(r#"
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	bf4201	mov		false	-	-	460
0	1e	push	ds	false	-	-	609
0	57	push	di	false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	d1e7	mov		false	-	-	460
0	81c73412	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	ba0600	mov		false	-	-	460
0	f7e2	mov		false	-	-	460
0	8bf8	mov		false	-	-	460
0	8dbb00f0	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov	ax, 0x1	false	-	-	460
0	99	mov		false	-	-	460
0	52	push		false	-	-	609
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	ff363412	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	0e	push		false	-	-	609
0	e80010	call		false	256	-	62
"#), 0, [256].into(), [(256, 4)].into(), None, false, None, 0), "null");
    check(9, word_call(&instructions(r#"
0	e80010	call		false	256	-	62
"#), 0, [256].into(), [(256, 2)].into(), None, false, None, 0), "null");
    check(10, word_call(&instructions(r#"
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	90	mov		false	-	-	460
0	e80010	call		false	256	-	62
"#), 0, [256].into(), [(256, 2)].into(), None, false, None, 0), "null");
    check(11, word_call(&instructions(r#"
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	bf4201	mov		false	-	-	460
0	1e	push	ds	false	-	-	609
0	57	push	di	false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	d1e7	mov		false	-	-	460
0	81c73412	mov		false	-	-	460
0	1e	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	8b46fa	mov		false	-	-	460
0	ba0600	mov		false	-	-	460
0	f7e2	mov		false	-	-	460
0	8bf8	mov		false	-	-	460
0	8dbb00f0	lea		false	-	-	332
0	16	push		false	-	-	609
0	57	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov	ax, 0x1	false	-	-	460
0	99	mov		false	-	-	460
0	52	push		false	-	-	609
0	50	push		false	-	-	609
0	e80010	call		false	256	-	62
0	ff363412	push		false	-	-	609
0	e80010	call		false	256	-	62
0	b80100	mov		false	-	-	460
0	50	push		false	-	-	609
0	0e	push		false	-	-	609
0	e80010	call		false	256	-	62
"#), 0, [2457].into(), [(256, 2)].into(), None, false, None, 0), "null");
}
