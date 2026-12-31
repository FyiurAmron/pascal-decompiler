//! BPC /CP embeds the RTM and DPMI host names in adjacent DOS stub fields.

const STOCK: &[u8] = b"rtm.exe\0dpmi16bi.ovl\0";

fn loader(bytes: &[u8]) -> Option<&[u8]> {
    let end = u32::from_le_bytes(bytes.get(60..64)?.try_into().ok()?) as usize;
    (bytes.starts_with(b"MZ") && bytes.get(end..)?.starts_with(b"NE")).then(|| &bytes[..end])
}

// Keep names readable in the Pascal source. Each field includes its terminator
// and any zero padding left by a shorter replacement.
fn filename(field: &[u8]) -> Option<String> {
    let end = field.iter().position(|&b| b == 0)?;
    let name = &field[..end];
    if name.is_empty() || !name.iter().all(u8::is_ascii_graphic)
        || field[end..].iter().any(|&b| b != 0)
    {
        return None;
    }
    let text = std::str::from_utf8(name).ok()?.replace('\'', "''");
    Some(format!("'{text}'{}", "#0".repeat(field.len() - end)))
}

/// Apply only the two runtime name changes to a BPC result and return the
/// equivalent standalone Pascal source. Invoke the utility with the EXE path.
/// The caller still compares the complete linked file against the input.
pub(super) fn customize(raw: &[u8], linked: &mut [u8]) -> Option<String> {
    let original = loader(raw)?;
    let stock = loader(linked)?;
    let offset = stock.windows(STOCK.len()).position(|w| w == STOCK)?;
    let end = offset + STOCK.len();
    if offset < 64 || original.len() != stock.len()
        || original[..offset] != stock[..offset] || original[end..] != stock[end..]
        || original[offset..end] == *STOCK
    {
        return None;
    }
    let ne = stock.len();
    let names = &original[offset..end];
    let (rtm, dpmi) = names.split_at(b"rtm.exe\0".len());
    let (rtm, dpmi) = (filename(rtm)?, filename(dpmi)?);
    linked[offset..end].copy_from_slice(names);
    Some(format!(r#"program PmLoader;
{{$I+}}
const
  NamesOffset = {offset};
  HeaderOffset = {ne};
type
  TNames = packed array[1..{size}] of Char;
const
  Stock: TNames = 'rtm.exe'#0'dpmi16bi.ovl'#0;
  Custom: TNames = {rtm}{dpmi};
var
  F: File;
  Names: TNames;
  Header: LongInt;
  Magic: Word;
begin
  if ParamCount <> 1 then Halt(1);
  Assign(F, ParamStr(1));
  Reset(F, 1);
  BlockRead(F, Magic, 2);
  if Magic <> $5A4D then Halt(1);
  Seek(F, $3C);
  BlockRead(F, Header, 4);
  if Header <> HeaderOffset then Halt(1);
  Seek(F, Header);
  BlockRead(F, Magic, 2);
  if Magic <> $454E then Halt(1);
  Seek(F, NamesOffset);
  BlockRead(F, Names, SizeOf(Names));
  if Names <> Stock then Halt(1);
  Seek(F, NamesOffset);
  BlockWrite(F, Custom, SizeOf(Custom));
  Close(F)
end.
"#, size = STOCK.len()))
}
