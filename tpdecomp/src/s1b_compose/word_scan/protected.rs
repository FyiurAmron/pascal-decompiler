//! Direct loads and pushes from the record selected by LES DI.
use super::{binary, word, Engine, MInsn, Scan, Scalar, Slot, Test, Value, SUM};

fn cell(scan: &Scan, operand: &[u8], wide: bool) -> Option<String> {
    let offset = crate::far_record::disp(operand)?;
    if !(0..32767).contains(&offset) { return None; }
    let subscript = match &scan.far_index {
        Some(index) if offset != 0 => format!("{index} + {offset}"),
        Some(index) => index.clone(),
        None => offset.to_string(),
    };
    let text = format!("{}[{subscript}]",scan.far.as_ref()?);
    Some(if wide { format!("Word((@{text})^)") } else { text })
}

fn read(scan: &Scan, operand: &[u8], wide: bool) -> Option<Value> {
    let text = cell(scan,operand,wide)?;
    Some(if wide { Value::atom(text,"word") } else { Value::atom(format!("Ord({text})"),"byte") })
}

impl Engine {
    // IMUL r16,r/m16,imm produces a scaled word without clobbering DX.
    pub(super) fn scaled_operand(&self, scan: &mut Scan, insn: &MInsn) -> Option<()> {
        let (arg, factor) = match insn.raw.as_slice() {
            [0x6b, arg @ .., n @ 1..=127] => (arg, i64::from(*n)),
            [0x69, arg @ .., lo, hi] => (arg, i64::from(i16::from_le_bytes([*lo,*hi]))),
            _ => return None,
        };
        let reg = arg.first()? & 0x38;
        if factor <= 0 || !matches!(reg, 0 | 0x38) { return None; }
        let mut value = if arg[0] & 0xc7 == 0xc0 && !scan.low && !scan.wide {
            scan.ax.take()?
        } else {
            self.word_operand(scan,arg,true)?
        };
        value.scale = value.scale.checked_mul(factor)?;
        if reg == 0x38 && scan.di.is_none() {
            scan.di = Some(vec![(value.text,value.scale)]);
        } else if reg == 0 && scan.ax.is_none() {
            scan.ax = Some(value);
            (scan.low,scan.wide) = (false,false);
        } else {
            return None;
        }
        Some(())
    }

    // BPC widens mixed Word and Integer sums even when the assignment
    // discards DX. Follow both halves until a low-word consumer is known.
    pub(super) fn extended_sum(&self, scan: &mut Scan, at: i64) -> Option<i64> {
        let [first, second, next, ..] = self.insns.get(at as usize..)? else { return None };
        if first.reloc || second.reloc || self.consumed.contains(&(at+1))
            || self.label_addrs.contains(&second.addr) || scan.ax.is_none()
        { return None; }
        let signed = scan.wide;
        if !signed && scan.dx.as_ref()?.constant() != Some(0) { return None; }
        let left = scan.ax.clone()?.plain().typed(signed);
        let value = match (first.raw.as_slice(), second.raw.as_slice()) {
            ([0x8b,0xc8], [0x8b,0xda]) if scan.saved.is_none() && scan.cx.is_none() && scan.bx.is_none() => {
                scan.saved = Some(left);
                scan.ax = None;
                scan.dx = None;
                scan.wide = false;
                return Some(2);
            }
            ([0x03,0xc1], [0x13,0xd3]) | ([0x2b,0xc1], [0x1b,0xd3]) => {
                let right = scan.saved.as_ref()?;
                let op = if first.raw[0] == 3 { "+" } else { "-" };
                format!("{} {op} {}", left.operand(SUM,false), right.operand(SUM,true))
            }
            ([op @ (0x05 | 0x2d),lo,hi], [0x83,carry,high])
                if (*op == 5 && *carry == 0xd2 || *op == 0x2d && *carry == 0xda) => {
                let n = word(*lo,*hi) + (i64::from(*high as i8) << 16);
                let op = if (*op == 5) == (n >= 0) { "+" } else { "-" };
                format!("{} {op} {}", left.operand(SUM,false), n.abs())
            }
            _ => return None,
        };
        let save = next.raw == [0x8b,0xc8];
        if !save && !matches!(next.raw.as_slice(), [0x50 | 0xa2 | 0xa3 | 0x88 | 0x89 | 0xc4,..]
            | [0x26,0x88 | 0x89,..]) { return None; }
        if first.raw.len() == 2 { scan.saved = None; }
        scan.wide = false;
        scan.dx = None;
        if save {
            scan.long = Some(Value { level: SUM, ..Value::atom(value,"longint") });
            scan.ax = None;
        } else {
            scan.ax = Some(Value::atom(format!("Word({value})"),"word"));
        }
        Some(2)
    }

    // Saving a computed ES:DI in two neighbouring stack words is the
    // usual start of a WITH. Retain the pointer if the whole scope cannot
    // be reconstructed, so later field references share the same view.
    pub(super) fn saved_pointer(&self, scan: &mut Scan, at: i64) -> Option<(String,i64)> {
        let code = self.insns.get(at as usize..)?;
        let ds = matches!(code.first()?.raw.as_slice(), [0x81,0xc7,_,_])
            && code.get(1)?.raw == [0x1e] && code.get(2)?.raw == [0x07];
        let n = if ds { 3 } else { 0 };
        let [low,high] = code.get(n..n+2)? else { return None };
        let ([0x89,0x7e,d], [0x8c,0x46,s]) = (low.raw.as_slice(),high.raw.as_slice()) else { return None };
        let depth = -i64::from(*d as i8);
        if depth < 4 || *s != d.wrapping_add(2) { return None; }
        let (anchor,kind) = self.ctx.frame_locals.get(&depth)?;
        if kind != "word" || self.ctx.frame_locals.get(&(depth-2))?.1 != "word" { return None; }
        let stop = at+n as i64+2;
        self.far_span(at,stop)?;
        let src = if ds {
            let [0x81,0xc7,lo,hi] = code[0].raw.as_slice() else { return None };
            let (src,view,_) = self.word_element(scan.di.as_ref()?,word(*lo,*hi),"byte")?;
            scan.views.push(view);
            scan.di = None;
            src
        } else {
            let src = format!("{}[{}]",scan.far.as_ref()?,scan.far_index.as_ref()?);
            scan.pending_pointer = false;
            src
        };
        let name = format!("Fields{depth}");
        scan.views.push((name.clone(),format!("PChar absolute {anchor}")));
        Some((format!("  {name} := @{src};"),stop))
    }

    pub(super) fn select_pointer(&self, scan: &mut Scan, at: i64) -> Option<()> {
        let ins = self.insns.get(at as usize)?;
        if ins.reloc || scan.di.is_some() || scan.pending_pointer { return None; }
        let (name, view) = if let [0xc4,0x3e,lo,hi] = ins.raw.as_slice() {
            let off = word(*lo,*hi);
            let (anchor,_) = self.ctx.variables.get(&off)?;
            if !anchor.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') { return None; }
            (format!("Ptr{off:04X}"),format!("PChar absolute {anchor}"))
        } else {
            let base = self.far_base(at)?;
            if base.end != at + 1 { return None; }
            base.view?
        };
        scan.far = Some(name.clone());
        scan.pending_pointer = true;
        scan.far_index = None;
        scan.views.push((name,view));
        Some(())
    }

    pub(super) fn far_test(&self, scan: &mut Scan, insn: &MInsn) -> Option<Test> {
        let test = match insn.raw.as_slice() {
            [0x26, op @ (0x3a | 0x3b), arg @ ..] if arg.first()? & 0x38 == 0 => {
                let right = read(scan,arg,*op == 0x3b)?;
                Some(Test::Compare(scan.ax.take()?,right))
            }
            [0x26, op @ (0x80 | 0x83), arg @ .., n] if arg.first()? & 0x38 == 0x38 => {
                let mut left = read(scan,arg,*op == 0x83)?;
                let next = self.insns.get(*self.by_addr.get(&insn.end())? as usize)?;
                let signed = matches!(next.raw.first(),Some(0x7c..=0x7f));
                if signed && *op == 0x80 {
                    left = Value::atom(format!("ShortInt({})",cell(scan,arg,false)?),"shortint");
                }
                let n = if signed || *op == 0x83 { i64::from(*n as i8) } else { i64::from(*n) };
                Some(Test::Compare(left,Value::number(n)))
            }
            [0x26, 0x81, arg @ .., lo,hi] if arg.first()? & 0x38 == 0x38 =>
                Some(Test::Compare(read(scan,arg,true)?,Value::number(word(*lo,*hi)))),
            _ => None,
        }?;
        scan.pending_pointer = false;
        Some(test)
    }

    pub(super) fn far_step(&self, scan: &mut Scan, insn: &MInsn) -> Option<Option<String>> {
        let [0x26, op, arg @ ..] = insn.raw.as_slice() else { return None };
        let reg = arg.first()? & 0x38;
        scan.pending_pointer = false;
        match op {
            0xff if reg == 0x30 => {
                let value = read(scan,arg,true)?;
                scan.narrow.remove(&scan.stack.len());
                scan.stack.push(Slot::Word(Scalar { text:value.text,kind:value.kind }));
            }
            0x8a | 0x8b if reg == 0 && scan.ax.is_none() => {
                scan.low = *op == 0x8a;
                scan.wide = false;
                scan.ax = Some(read(scan,arg,!scan.low)?);
            }
            0x03 | 0x2b if reg == 0 && !scan.low => {
                let right = read(scan,arg,true)?;
                scan.ax = Some(binary(scan.ax.take()?,if *op == 3 { "+" } else { "-" },right,SUM)?);
            }
            0x88 | 0x89 if reg == 0 && !scan.wide && (*op == 0x88 || !scan.low) => {
                let target = cell(scan,arg,*op == 0x89)?;
                let value = scan.ax.take()?.plain();
                if !matches!(value.kind.as_str(),"word"|"integer"|"shortint"|"byte"|"number") { return None; }
                let text = if *op == 0x88 { format!("Chr({})",value.text) } else { value.text };
                return Some(Some(format!("  {target} := {text};")));
            }
            _ => return None,
        }
        Some(None)
    }
}
