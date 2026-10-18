program Bombki;
var
  G0052: Integer;
  G0054: Integer;
  G0056: Integer;
  G0058: Integer;
  G005A: Integer;
  G005C: Integer;
  G005E: Integer;
  G0060: Integer;
  G0062: Integer;
  F0064: Integer;
  G0066: Word;
  G0068: Word;
  G006A: Word;
  G006C: Integer;
  G006E: Integer;
  G0070: Integer;
  F0072: Integer;
  G0074: Integer;
  G0076: Integer;
  G0078: Integer;
  G007A: Integer;
  G007C: Integer;
  G007E: Text;
  G017E: Integer;
  G0180: Integer;
  G0182: Integer;
  G0184: Integer;
  G0186: Integer;
  G0188: Integer;
  G018A: Integer;
  G018C: Integer;
  G018E: Integer;
  G0190: Integer;
  G0192: Integer;
  G0194: Integer;
  G0196: Integer;
  G0198: Integer;
  G019A: Integer;
  G019C: Integer;
  G019E: Integer;
  G01A0: Integer;
  G01A2: Integer;
  G01A4: Integer;
  G01A6: Integer;
  G01A8: Integer;
  G01AA: Integer;
  G01AC: Integer;
  G01AE: Integer;
  G01B0: Integer;
  G01B2: Integer;
  F01B4: Integer;
  G01B6: Word;
  G01B8: Word;
  F01BA: Double;
  G01C2: Integer;
  G01C4: Integer;
  G01C6: Integer;
  G01C8: Integer;
  G01CA: Integer;
  G01CC: Integer;
  G01CE: Integer;
  G01D0: Integer;
  G01D2: Integer;
  G01D4: Integer;
  G01D6: Word;
  G01D8: Integer;
  G01DA: Integer;
  G01DC: Integer;
  G01DE: Integer;
  G01E0: Integer;
  F01E2: array[0..47] of Byte;
  G0212: Integer;
  F0214: Integer;
  G0216: Integer;
  G0218: Integer;
  G021A: LongInt;
  G021E: LongInt;
  G0222: Integer;
  G0224: Integer;
  F0226: Double;
  G022E: Integer;
  G0230: Integer;
  F0232: array[0..21] of Byte;
  G0248: Integer;
  G024A: Integer;
  B024C: array[0..23] of ShortInt;
  G0264: string;
  F0364: array[0..511] of Byte;
  G0564: string;
  G0664: Integer;
  G0666: Word;
  G0668: Word;
  G066A: Word;
  G066C: Word;
  G066E: Word;
  G0670: Word;
  G0672: Word;
  G0674: Word;
  G0676: Word;
  G0678: Word;
  G067A: Word;
  G067C: Word;
  G067E: Word;
  G0680: Word;
  G0682: Word;
  G0684: Word;
  G0686: Integer;
  G0688: Word;
  G068A: Integer;
  G068C: Integer;
  F068E: array[0..19] of Byte;
  G06A2: Text;
  G07A2: Text;
{$S-}
procedure TPD_CODE_PREFIX_00;
begin
  asm
    push bp
    mov bp, sp
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  if G0190 < 11 then begin
    G0062 := 10;
  end;
  if (G0190 > 10) and (G0190 < 13) then begin
    G0062 := 11;
  end;
  if (G0190 > 12) and (G0190 < 16) then begin
    G0062 := 12;
  end;
  if (G0190 > 15) and (G0190 < 19) then begin
    G0062 := 13;
  end;
  if (G0190 > 18) and (G0190 < 21) then begin
    G0062 := 14;
  end;
  if (G0190 > 20) and (G0190 < 25) then begin
    G0062 := 15;
  end;
  if G0190 > 24 then begin
    G0062 := 16;
  end;
  if B024C[9] < 0 then begin
    G0062 := G0062 + 4;
  end;
  WriteLn('NOSISZ ZE SOBA:');
  if G017E <= -10 then begin
    WriteLn('STARY ZARDZEWIALY MIECZ');
  end;
  if G0184 <= -10 then begin
    WriteLn('OKRAGLA MALA TARCZA');
  end;
  if G0186 <= -10 then begin
    WriteLn('ZAKRWAWIONE SERCE');
  end;
  if G0188 <= -10 then begin
    WriteLn('DYPLOM MUD SZKOLY');
  end;
  if G01A0 <= -10 then begin
    WriteLn('SMACZNY POLANY LIKIEREM PACZEK', G01A0:10);
  end;
  if G01A2 <= -10 then begin
    WriteLn('SMACZNE CIASTKO ', G01A2:10);
  end;
  if G01A4 <= -10 then begin
    WriteLn('TWARDA SUCHA RACJE', G01A4:10);
  end;
  if G01A8 <= -10 then begin
    WriteLn('OKRAGLA PACHNACA BULKA', G01A8:10);
  end;
  if G01A6 <= -10 then begin
    WriteLn('DUZY CIEPLY CHLEB', G01A6:10);
  end;
  if G01AA <= -10 then begin
    WriteLn('DLUGA I SMACZNA WEKE', G01AA:10);
  end;
  if B024C[13] <= -10 then begin
    WriteLn('PYSZNY BIGOS Z KAPUSTA Z WROGA', B024C[13]:10);
  end;
  if G007C <= -10 then begin
    WriteLn('OZEWIAJACE PIWSKO Z KONKRETNYM KLIMATEM', G007C div 10);
  end;
  if G018A <= -10 then begin
    WriteLn('CIEZKA FAJKA OD DZIADA MROZA', G018A);
  end;
  if G0216 <= -10 then begin
    WriteLn('KOMPLET UBRAN FIRMY "SYF"', G0216);
  end;
  if G0222 <= -10 then begin
    WriteLn('GARNITUR Z KOLCAMI', G0222);
  end;
  if G0192 <= -10 then begin
    WriteLn('MALA BUTELKE MANY', G0192);
  end;
  if B024C[15] <= -10 then begin
    WriteLn('DELIKATNY CHOC SZORSTKI LISTEK', B024C[15]);
  end;
  if G022E <= -10 then begin
    WriteLn('KASETA LIROYA : L - JAK LIROY ', G022E);
  end;
  if B024C[11] <= -10 then begin
    WriteLn('PIGULKA TRANSPORTUJACA (M:G) ', B024C[11]);
  end;
  if G021E <= -10 then begin
    WriteLn('PRZEPUSTKA WLASNORECZNIE PODPISANA PRZEZ QUEST-MASTERA ', G021E);
  end;
  if G0230 <= -10 then begin
    WriteLn('SCROLL Z CZAREM : POROWNYWANIE ', G0230);
  end;
  if G007A <= -10 then begin
    WriteLn('SCROLL Z CZAREM : POWROT ', G007A);
  end;
  WriteLn('W SUMIE MASZ ', G0182, '/', G0062, ' PRZEDMIOTOW');
  if G0054 = 0 then begin
    WriteLn('BIJESZ SIE NA PIESCI');
  end;
  if G0060 = 0 then begin
    WriteLn('NIE MASZ ZADNEJ OCHRONY');
  end;
  if G0264 = '' then begin
    WriteLn('JESTES NAGI !!!!!!!!');
  end;
  if G0264 = 'SYF' then begin
    WriteLn('MASZ NA SOBIE KOMPLET UBRAN FIRMY "SYF"');
  end;
  if G0264 = 'GARNITUR' then begin
    WriteLn('MASZ NA SOBIE GRANITUR Z KOLCAMI ');
  end;
  if (G0060 = 1) and (G0184 = -100) then begin
    WriteLn('TWOJA OCHRONA JEST MALA TARCZA');
  end;
  if (G0054 = 1) and (G017E = -100) then begin
    WriteLn('JAKO BRONI UZYWASZ STAREGO MIECZA');
  end;
  WriteLn('MASZ ', G021A, ' MONET I ', G0194, ' PRAKTYK');
  if B024C[16] = 1 then begin
    WriteLn('JESTES NA PIERWSZYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 700 - G01D4, ' KUNSZTU');
  end;
  if B024C[16] = 2 then begin
    WriteLn('JESTES NA DRUGIM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 725 - G01D4, ' KUNSZTU');
  end;
  if B024C[16] = 3 then begin
    WriteLn('JESTES NA TRZECIM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 730 - G01D4, 'KUNSZTU');
  end;
  if B024C[16] = 4 then begin
    WriteLn('JESTES NA CZWARTYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 735 - G01D4 + B024C[16], ' KUNSZTU');
  end;
  if B024C[16] = 5 then begin
    WriteLn('JESTES NA PIATYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 735 - G01D4 + B024C[16], ' KUNSZTU');
  end;
  if B024C[16] = 6 then begin
    WriteLn('JESTES NA SZ'#224'STYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 735 - G01D4 + B024C[16], ' KUNSZTU');
  end;
  if B024C[16] = 7 then begin
    WriteLn('JESTES NA SIODMYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 735 - G01D4 + B024C[16], ' KUNSZTU');
  end;
  if B024C[16] = 8 then begin
    WriteLn('JESTES NA OSMYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 735 - G01D4 + B024C[16], ' KUNSZTU');
  end;
  if B024C[16] = 9 then begin
    WriteLn('JESTES NA DZIEWIATYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 735 - G01D4 + B024C[16] * 2, ' KUNSZTU');
  end;
  if B024C[16] = 10 then begin
    WriteLn('JESTES NA DZIESIATYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 735 - G01D4 + B024C[16] * 2, ' KUNSZTU');
  end;
  if B024C[16] = 11 then begin
    WriteLn('JESTES NA JEDENASTYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 735 - G01D4 + B024C[16] * 2, ' KUNSZTU');
  end;
  if B024C[16] = 12 then begin
    WriteLn('JESTES NA DWUNASTYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 735 - G01D4 + B024C[16] * 2, ' KUNSZTU');
  end;
  if B024C[16] = 13 then begin
    WriteLn('JESTES NA TRZYNASTYM LEVELU A DO NASTEPNEGO BRAKUJE CI ', 735 - G01D4 + B024C[16] * 2, ' KUNSZTU');
  end;
  if B024C[16] > 13 then begin
    WriteLn('JESTES NA BARDZO WYSOKIM LEVELU A DO NASTEPNEGO BRAKUJE CI TYLKO',
    735 - G01D4 + B024C[16] * 2, ' KUNSZTU');
  end;
  WriteLn('TWOJE PARAMETRY : SILA - ', G018E, '/', G0198, ' ZRECZNOSC - ', G0190, '/', G019A,
    ' MADROSC - ', G018C, '/', G0196);
  G006E := 10 * G01C4 + G01C2;
  WriteLn('S.Z-', G006E, '                    FUKSROLL-', G0224);
  WriteLn('MASZ ', G01AC, '/', G01AE, ' MANY');
  WriteLn('MASZ ', G019C, '/', G0664, ' ENERGII');
  if G0248 = 1 then begin
    WriteLn('TWOJ AKTUALNY QUEST - ZABIC MUSISZ JESZCZE ', G024A, ' POTWOROW');
  end;
  if G0248 > 1 then begin
    WriteLn('TWOJ AKTUALNY QUEST - ZABIC MUSISZ JESZCZE ', G024A - 150, ' POTWOROW');
  end;
  if B024C[22] <> 0 then begin
    WriteLn('NIE ZAPOMNIALES O POKRZYWIE W SADACH DUNCANA???');
  end;
  asm
    pop bp
  end;
end;
procedure TPD_CODE_PREFIX_01;
label L16FE;
begin
  asm
    push bp
    mov bp, sp
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
    db 9Ah, 2Bh, 02h, 0C4h, 1Bh
  end;
  L16FE:
  WriteLn('NAPISZ SWA RASE : OLBRZYM , NIMFA , UFOK , CZAROMIL , CZLOWIEK , POL-ELF');
  ReadLn(G0564);
  if G0564 = 'CZLOWIEK' then begin
    G018E := 10;
    G0190 := 10;
    G018C := 10;
    G0198 := 15;
    G019A := 15;
    G0196 := 15;
  end;
  if G0564 = 'OLBRZYM' then begin
    G018E := 13;
    G0190 := 13;
    G018C := 5;
    G0198 := 20;
    G019A := 20;
    G0196 := 7;
    G01AE := G01AE - 30;
  end;
  if G0564 = 'NIMFA' then begin
    G018E := 10;
    G0190 := 13;
    G018C := 7;
    G0198 := 15;
    G019A := 20;
    G0196 := 11;
  end;
  if G0564 = 'POL-ELF' then begin
    G018E := 6;
    G0190 := 16;
    G018C := 8;
    G0198 := 10;
    G019A := 24;
    G0196 := 12;
    G01AE := G01AE - 20;
    G021A := G021A + 30;
    G0664 := G0664 - 5;
    G019C := G019C - 5;
  end;
  if G0564 = 'UFOK' then begin
    G018E := 9;
    G0190 := 9;
    G018C := 13;
    G0198 := 13;
    G019A := 14;
    G0196 := 20;
    G01AE := G01AE + 50;
  end;
  if G0564 = 'CZAROMIL' then begin
    G018E := 6;
    G0190 := 7;
    G018C := 16;
    G01AE := G01AE + 150;
    G0198 := 9;
    G019A := 11;
    G0196 := 25;
  end;
  if (G0564 <> 'CZLOWIEK') and (G0564 <> 'OLBRZYM') then begin
    if (G0564 <> 'NIMFA') and (G0564 <> 'UFOK') and (G0564 <> 'CZAROMIL') and (G0564 <> 'POL-ELF') then begin
      goto L16FE;
    end;
  end;
  WriteLn('PODAJE SWE IMIE (I TAK MNIE TO NIE OBCHODZI)');
  ReadLn(G0564);
  G019C := 50;
  G0194 := 10;
  G0058 := 12;
  G068C := 13;
  G005A := 14;
  G005C := 15;
  G005E := 16;
  B024C[16] := 1;
  G01AE := G01AE + 100;
  G01AC := G01AE;
  asm
    db 9Ah, 0FAh, 00h, 9Dh, 12h
  end;
  WriteLn('WITAJ W MUD-ZIE INTERAKTYWNIEJ FORMIE ROZRYWKI');
  WriteLn('MUD JEST TO BARDZO SKOMPLIKOWANA GRA INTERNETOWA');
  WriteLn('TEN PROGRAM NIE JEST IDENTYCZNY JAK MUD TYLE ZE NIE GRA W TO 1000 OSOB');
  WriteLn('DZIEKI TEMU PROGRAMOWI NAUCZYSZ SIE GRAC W PRAWDZIWEGO MUDA');
  WriteLn('ALE MAM NADZIEJE ZE ROZRYWKA TA BEDZIE DLA CIEBIE NOWYM WYZWANIEM');
  WriteLn('W CZASIE GRY BEDZIESZ POZNAWAL CORAZ TO NOWE KOMENDY');
  WriteLn('ALE JAK NARAZIE TYLKO KILKA Z NIECH');
  WriteLn('KOMENDA EXIT PODAJE WSZYSTKIE AKTUALNIE DOSTEPNE WYJSCIA');
  WriteLn('PORUSZASZ SIE ZA POMOCA KOMEND POLNOC POLODNIE WSCHOD ZACHOD GORA DOL');
  WriteLn('ABY SIE PATRZEC UZYJ KOMENDY PATRZ RAZEM Z RZECZA KTORA CHCESZ OBEJRZECZ');
  asm
    pop bp
  end;
end;
procedure TPD_CODE_PREFIX_02;
begin
  asm
    push bp
    mov bp, sp
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  if (G0564 = 'ZABIJ OWCZAREK') and (G0668 = G01D6) then begin
    asm
      db 9Ah, 46h, 00h, 9Dh, 12h
    end;
    G0668 := 0;
  end;
  if (G0564 = 'ZABIJ PIESEK') and (G066E = G01D6) then begin
    asm
      db 9Ah, 46h, 00h, 9Dh, 12h
    end;
    G066E := 0;
  end;
  if (G0564 = 'ZABIJ JAMNIK') and (G0666 = G01D6) then begin
    asm
      db 9Ah, 46h, 00h, 9Dh, 12h
    end;
    G0666 := 0;
  end;
  if (G0564 = 'ZABIJ SPANIEL') and (G066A = G01D6) then begin
    asm
      db 9Ah, 46h, 00h, 9Dh, 12h
    end;
    G066A := 0;
    WriteLn('GDY NAGLE!!!! NIEBIOSA SIE OTWIERAJA');
    WriteLn('A SPANIEL PRZEMAWIA DO CIEBIE LUDZKIM GLOSEM !!!!!');
    WriteLn('HAU HAU CHAMIE PO CO MNIE ZABILES ??? ');
  end;
  if (G0564 = 'ZABIJ PUDEL') and (G066C = G01D6) then begin
    asm
      db 9Ah, 46h, 00h, 9Dh, 12h
    end;
    G066C := 0;
  end;
  if (G0564 = 'ZABIJ TAKSOWKARZ') and (G0670 = G01D6) then begin
    asm
      db 9Ah, 0D4h, 12h, 9Dh, 12h
    end;
    G0670 := 0;
    asm
      db 9Ah, 0E9h, 2Dh, 9Dh, 12h
    end;
  end;
  if (G0564 = 'ZABIJ SPRZEDAWCA') and (G0672 = G01D6) then begin
    asm
      db 9Ah, 0D4h, 12h, 9Dh, 12h
    end;
    G0672 := 0;
    asm
      db 9Ah, 0E9h, 2Dh, 9Dh, 12h
    end;
  end;
  if (G0564 = 'ZABIJ ZAMIATACZ') and (G0674 = G01D6) then begin
    asm
      db 9Ah, 0D4h, 12h, 9Dh, 12h
    end;
    G0674 := 0;
    G019E := Random(100);
    if (G019E < 35) and (G0216 = 0) then begin
      WriteLn('ZYSKALES KOMPLET OBRABIAJAC ZAMIATACZA');
      G0216 := G0216 - 10;
    end;
  end;
  if (G0564 = 'ZABIJ PIJAK') and (G0676 = G01D6) then begin
    asm
      db 9Ah, 0D4h, 12h, 9Dh, 12h
    end;
    G0676 := 0;
  end;
  if (G0564 = 'ZABIJ ZEBRAK') and (G0678 = G01D6) then begin
    asm
      db 9Ah, 0D4h, 12h, 9Dh, 12h
    end;
    if G019C > 0 then begin
      G019E := Random(10);
      WriteLn('Z GRUBEGO PORTFELA ZEBRAKA WYCIAGASZ BONUS !!! ', G019E, ' MONET!');
      G021A := G021A + G019E;
      G0678 := 0;
    end;
  end;
  asm
    pop bp
  end;
end;
procedure TPD_CODE_PREFIX_03;
label L291C;
begin
  asm
    push bp
    mov bp, sp
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  if G0564 = 'PATRZ PLAKAT' then begin
    WriteLn('NA PLAKACIE PISZE:');
    WriteLn('MOZESZ CWICZYC UZYWAJAC KOMENDY CWICZ RAZEM Z ');
    if G018C < 11 then begin
      WriteLn('Z NICZYM BO MASZ ZA MALA MADROSC');
    end;
    if (G018C > 10) and (G018E > 11) then begin
      WriteLn('KOPAC - KOMENDA:KOP ');
    end;
    if (G018C > 10) and (G0190 > 10) then begin
      WriteLn('UCIEKAC - KOMENDA : ZWIEJ ');
    end;
    if (G018C > 15) and (G0190 > 11) then begin
      WriteLn('PAROWANIE - SAMOCZYNNIE ');
    end;
    if G018C > 11 then begin
      WriteLn('POROWNANIE-KOMEDA POROWNAJ');
    end;
    if G018C > 18 then begin
      WriteLn('POTRAWKI-SAMOCZYNNIE , PO WALCE');
    end;
    if G018C > 17 then begin
      WriteLn('POWROT-KOMEDA POWROT');
    end;
    if G0190 > 20 then begin
      WriteLn('ZRECZNE RECE - KOMENDA : RECE');
    end;
    if (G018E > 20) and (G0190 > 10) then begin
      WriteLn('KRZEPA : SAMOCZYNNIE');
    end;
    if (G018C > 19) and (G0190 > 10) and (G018E > 10) then begin
      WriteLn('TARGOWANIE SIE : SAMOCZYNNIE');
    end;
    if (G018E > 25) and (G018C > 12) then begin
      WriteLn('WIROWANIE - SAMOCZYNNIE ');
    end;
    if (G018E > 29) and (G018C > 14) then begin
      WriteLn('FATALITY - SAMOCZYNNIE ');
    end;
    if G0190 > 22 then begin
      WriteLn('COMBO - SAMOCZYNNIE ');
    end;
    if G0190 > 28 then begin
      WriteLn('SUPER COMBO - SAMOCZYNNIE ');
    end;
    if G018C > 22 then begin
      WriteLn('TRUCIZNA - SAMOCZYNNIE');
    end;
    if G018C > 23 then begin
      WriteLn('UZDRAWIANIE - KOMENDA UZDROW');
    end;
    if (G0190 > 24) and (G018C > 14) and (G018E > 14) then begin
      WriteLn('MOCNY SEN - SAMOCZYNNIE ');
    end;
    if G018C > 24 then begin
      WriteLn('OSLEPIANIE  - KOMEDA OSLEP ');
    end;
    if G018C > 26 then begin
      WriteLn('NEKROMANCJA - SAMOCZYNNIE ');
    end;
    if (G018E > 12) and (G018C > 19) and (G0190 > 12) then begin
      WriteLn('SZAL - KOMEDNA SZAL');
    end;
    if (G0190 > 22) and (G018C > 16) then begin
      WriteLn('SIATKA - KOMENDA SIATKA');
    end;
    if G0190 > 30 then begin
      WriteLn('CIOS W PLECY - KOMENDA CIOS W (COS)');
    end;
    if G018C > 29 then begin
      WriteLn('ROZPALANIE OGNISKA - KOMENDA ROZPAL');
    end;
    if G018C > 19 then begin
      WriteLn('HIPER SPEED - KOMENDA SPEED');
    end;
    if (G018C > 23) and (G0190 > 12) then begin
      WriteLn('PIECZENIE - KOMENDA PIECZ');
    end;
    WriteLn('W STANIE PODSWIADOMOSCI KOMEDA ZDOLNOSCI SPRAWDZI TWE ZDOLNOSCI');
  end;
  if (G0564 = 'CWICZ KOPAC') and (G018C > 10) and (G018E > 11) and (G0194 > 0) then begin
    G01C8 := G01C8 + G018C;
    G0194 := G0194 - 1;
    WriteLn('CWICZYSZ KOPANIE - PRAWDOPODOBIENSTWO JEST TERAZ ', G01C8, '% MASZ ', G0194, ' PRAKTYK');
  end;
  if G0564 = 'CWICZ UCIEKAC' then begin
    if G018C <= 10 then begin
      goto L291C;
    end;
    if G0190 <= 10 then begin
      goto L291C;
    end;
    if (G0194 > 0) and (G01CE < 85) then begin
      G01CE := G01CE + G018C + G0190 - 5;
      G0194 := G0194 - 1;
      WriteLn('CWICZYSZ UCIEKANIE - PRAWDOPODOBIENSTWO JEST TERAZ ', G01CE, '% MASZ ', G0194, ' PRAKTYK');
      goto L291C;
    end;
    WriteLn('ALBO MASZ ZA DOBRZE WYTRENOWANE ALBO ZA MALO PRAKTYK');
  end;
  L291C:
  if G0564 = 'CWICZ POWROT' then begin
    if (G018C > 17) and (G0078 < 90) and (G0194 > 0) then begin
      G0078 := G018C * 2 + G0078 - 3;
      G0194 := G0194 - 1;
      WriteLn('CWICZYSZ POWRACANIE - PRAWDOPODOBIENSTWO JEST TERAZ ', G0078, '% MASZ ', G0194, ' PRAKTYK');
    end;
  end;
  if G0564 = 'CWICZ PAROWANIE' then begin
    if (G018C > 15) and (G0190 > 11) and (G01C6 < 90) and (G0194 > 0) then begin
      G01C6 := G01C6 + G018C + G0190 - 14;
      G0194 := G0194 - 1;
      WriteLn('CWICZYSZ PAROWANIE - PRAWDOPODOBIENSTWO JEST TERAZ ', G01C6, '% MASZ ', G0194, ' PRAKTYK');
    end;
  end;
  if G0564 = 'CWICZ POROWNANIE' then begin
    if (G018C > 11) and (B024C[17] < 90) and (G0194 > 0) then begin
      B024C[17] := B024C[17] + G018C * 3 - 9;
      G0194 := G0194 - 1;
      WriteLn('CWICZYSZ POROWNYWANIE - PRAWDOPODOBIENSTWO JEST TERAZ ', B024C[17], '% MASZ ', G0194, ' PRAKTYK');
    end;
  end;
  if (G0564 = 'CWICZ POTRAWKI') and (G018C > 18) and (B024C[12] < 90) and (G0194 > 0) then begin
    B024C[12] := B024C[12] + G018C + 1;
    G0194 := G0194 - 1;
    WriteLn('CWICZYSZ POTRAWKI - PRAWDOPODOBIENSTWO JEST TERAZ ', B024C[12], '% MASZ ', G0194, ' PRAKTYK');
  end;
  asm
    pop bp
  end;
end;
procedure TPD_CODE_PREFIX_04;
begin
  asm
    push bp
    mov bp, sp
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  G0564 := 'JA';
  G0056 := 1;
  WriteLn('ALL RIGHT !!! GRA ZAPISANA! ;)');
  asm
    db 9Ah, 63h, 92h, 9Dh, 12h
    db 9Ah, 0CCh, 01h, 0Fh, 1Ch
  end;
  Assign(G007E, 'pliki.tpu');
  Rewrite(G007E);
  WriteLn(G007E, G01AC * 4);
  WriteLn(G007E, B024C[16] + 23);
  WriteLn(G007E, G017E);
  WriteLn(G007E, G018A);
  WriteLn(G007E, G0188);
  WriteLn(G007E, G0184);
  WriteLn(G007E, G0222);
  WriteLn(G007E, G01D4);
  WriteLn(G007E, (G019C + 40) * 4);
  WriteLn(G007E, G0180);
  WriteLn(G007E, G0190 + 12);
  WriteLn(G007E, G018E - 24);
  WriteLn(G007E, G018C);
  WriteLn(G007E, G0194);
  WriteLn(G007E, G006C);
  WriteLn(G007E, G0052);
  WriteLn(G007E, G01B2);
  WriteLn(G007E, G018C * G021A);
  WriteLn(G007E, G0212);
  WriteLn(G007E, G0664);
  WriteLn(G007E, G0062);
  WriteLn(G007E, B024C[17]);
  WriteLn(G007E, G01AE);
  WriteLn(G007E, G0198);
  WriteLn(G007E, G019A);
  WriteLn(G007E, G0196);
  WriteLn(G007E, G0182);
  WriteLn(G007E, G01C2);
  WriteLn(G007E, G0224);
  WriteLn(G007E, G0054);
  WriteLn(G007E, G0218);
  WriteLn(G007E, G0686);
  WriteLn(G007E, G0056);
  WriteLn(G007E, G0058);
  WriteLn(G007E, G068C);
  WriteLn(G007E, G005A);
  WriteLn(G007E, G005C);
  WriteLn(G007E, G005E);
  WriteLn(G007E, G0060);
  WriteLn(G007E, G006E);
  WriteLn(G007E, B024C[12]);
  WriteLn(G007E, G0074);
  WriteLn(G007E, G0076);
  WriteLn(G007E, G0186);
  WriteLn(G007E, G0192);
  WriteLn(G007E, G01A2);
  WriteLn(G007E, G01A4);
  WriteLn(G007E, G01A6);
  WriteLn(G007E, G01A8);
  WriteLn(G007E, G01AA);
  WriteLn(G007E, G01A6);
  WriteLn(G007E, G01A8);
  WriteLn(G007E, G01C4);
  WriteLn(G007E, G01C6);
  WriteLn(G007E, G01C8);
  WriteLn(G007E, G01CA);
  WriteLn(G007E, G01CC);
  WriteLn(G007E, G01CE);
  WriteLn(G007E, G01D0);
  WriteLn(G007E, G01D2);
  WriteLn(G007E, G01D8);
  WriteLn(G007E, G0216);
  WriteLn(G007E, G022E);
  WriteLn(G007E, B024C[11]);
  WriteLn(G007E, G01DA);
  WriteLn(G007E, G01DC);
  WriteLn(G007E, G01DE);
  WriteLn(G007E, G0248);
  WriteLn(G007E, G024A);
  WriteLn(G007E, G01E0);
  WriteLn(G007E, B024C[15]);
  WriteLn(G007E, G0078);
  WriteLn(G007E, B024C[13]);
  WriteLn(G007E, G007C);
  WriteLn(G007E, G0230);
  WriteLn(G007E, G007A);
  WriteLn(G007E, G068A);
  WriteLn(G007E, B024C[22]);
  WriteLn(G007E, B024C[9]);
  WriteLn(G007E, B024C[21]);
  WriteLn(G007E, G0264);
  Close(G007E);
  asm
    pop bp
  end;
end;
procedure TPD_CODE_PREFIX_05;
label L37CF, L37DC;
begin
  asm
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  WriteLn('AJAJAJAJ TWOJA GLOWA NAWALA JAK TESCIOWA!!!');
  WriteLn('NIC NA TO NIE PORADZE , TRZEBA BYLO SIE STARAC');
  WriteLn('NAGLE REFLEKSJA - DO JASNEJ CENZURY JAK SIE WALCZYLO TYM MIECZEM?');
  WriteLn('NIESTETY WRAZ ZE SMIERCIA TRACISZ KUNSZT ADEKWATNIE DO TWOJEGO LEVELKA');
  WriteLn('POJAWISZ SIE W CENTRUM MIASTA ..... POWODZENIA');
  WriteLn('P.S : AHA POTWORY SIE ODREGENEROWALY');
  WriteLn('P.S.2 : Z OSTATNIEJ CHWILI : HE HE HE SPROBOJ ODLOADOWAC POSTAC >:)');
  asm
    cmp word ptr [248h], 1
    jne L37CF
  end;
  G024A := 50;
  L37CF:
  asm
    cmp word ptr [248h], 1
    jle L37DC
  end;
  G024A := 200;
  L37DC:
  asm
    mov ax, word ptr [664h]
    mov word ptr [19Ch], ax
  end;
  G01D4 := G01D4 - 250 + Random(50) - 5 * B024C[16];
  G01D6 := 20;
  asm
    db 9Ah, 0FAh, 00h, 9Dh, 12h
  end;
  G0564 := 'PAMIETAJ';
  ReadLn;
  asm
    call TPD_CODE_PREFIX_04
  end;
end;
procedure TPD_CODE_PREFIX_06;
label L3B04, L3B65, L3BC6, L3C27, L3C88;
begin
  asm
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  if G0564 = 'LISTA' then begin
    WriteLn('NAZWA         CENA');
    WriteLn('PACZEK     :   8  ');
    WriteLn('CIASTKO    :   12 ');
    WriteLn('SUCHA RACJA:   15 ');
    WriteLn('BULKA      :   19 ');
    WriteLn('CHLEB      :   24 ');
    WriteLn('WEKA       :   29 ');
  end;
  asm
    call TPD_CODE_PREFIX_02
  end;
  if G0564 = 'KUP PACZEK' then begin
    asm
      cmp word ptr [21Ch], 0
      jg @L3AC4
      jl L3B04
      cmp word ptr [21Ah], 8
      jb L3B04
      @L3AC4:
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
      mov ax, word ptr [1A0h]
      sub ax, 0Ah
      mov word ptr [1A0h], ax
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 8
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
    end;
    WriteLn('KUPUJESZ PACZEK ZA 8 MONET');
  end;
  L3B04:
  if G0564 = 'KUP CIASTKO' then begin
    asm
      cmp word ptr [21Ch], 0
      jg @L3B25
      jl L3B65
      cmp word ptr [21Ah], 0Ch
      jb L3B65
      @L3B25:
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
      mov ax, word ptr [1A2h]
      sub ax, 0Ah
      mov word ptr [1A2h], ax
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 0Ch
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
    end;
    WriteLn('KUPUJESZ CIASTKO ZA 12 MONET');
  end;
  L3B65:
  if G0564 = 'KUP SUCHA RACJA' then begin
    asm
      cmp word ptr [21Ch], 0
      jg @L3B86
      jl L3BC6
      cmp word ptr [21Ah], 0Fh
      jb L3BC6
      @L3B86:
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
      mov ax, word ptr [1A4h]
      sub ax, 0Ah
      mov word ptr [1A4h], ax
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 0Fh
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
    end;
    WriteLn('KUPUJESZ SUCHA RACJE ZA 15 MONET');
  end;
  L3BC6:
  if G0564 = 'KUP BULKA' then begin
    asm
      cmp word ptr [21Ch], 0
      jg @L3BE7
      jl L3C27
      cmp word ptr [21Ah], 13h
      jb L3C27
      @L3BE7:
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
      mov ax, word ptr [1A8h]
      sub ax, 0Ah
      mov word ptr [1A8h], ax
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 13h
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
    end;
    WriteLn('KUPUJESZ BULKE ZA 19 MONET');
  end;
  L3C27:
  if G0564 = 'KUP CHLEB' then begin
    asm
      cmp word ptr [21Ch], 0
      jg @L3C48
      jl L3C88
      cmp word ptr [21Ah], 18h
      jb L3C88
      @L3C48:
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
      mov ax, word ptr [1A6h]
      sub ax, 0Ah
      mov word ptr [1A6h], ax
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 18h
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
    end;
    WriteLn('KUPUJESZ CHLEB ZA 24 MONET');
  end;
  L3C88:
  if G0564 = 'KUP WEKA' then begin
    asm
      cmp word ptr [21Ch], 0
      jg @L3CA9
      db 7Ch, 47h
      cmp word ptr [21Ah], 1Dh
      db 72h, 40h
      @L3CA9:
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
      mov ax, word ptr [1AAh]
      sub ax, 0Ah
      mov word ptr [1AAh], ax
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 1Dh
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
    end;
    WriteLn('KUPUJESZ WEKE ZA 29 MONET');
  end;
end;
procedure TPD_CODE_PREFIX_07;
label L3EEB, L3F0E, L3F98, L4008, L406D;
begin
  asm
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  if G0564 = 'LISTA' then begin
    WriteLn('NAZWA         CENA');
    asm
      cmp word ptr [17Eh], 0
      jne L3EEB
    end;
    WriteLn('!STARY! MIECZ           :   70  10%-50%');
    L3EEB:
    asm
      cmp word ptr [184h], 0
      jne L3F0E
    end;
    WriteLn('!MALA! TARCZA           :   15  10%-50%');
    L3F0E:
    WriteLn('DLUGI MIECZ GLADIATORA  : 3200  2%');
  end;
  asm
    call TPD_CODE_PREFIX_02
  end;
  if G0564 = 'KUP STARY' then begin
    asm
      cmp word ptr [17Eh], 0
      jne L3F98
      cmp word ptr [21Ch], 0
      jg @L3F55
      jl L3F98
      cmp word ptr [21Ah], 46h
      jb L3F98
      @L3F55:
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
    end;
    G017E := -10;
    asm
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 46h
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
    end;
    WriteLn('KUPUJESZ ZWYKLY MALY !STARY! MIECZYK ZA 70 MONET');
    G0066 := 500;
  end;
  L3F98:
  if G0564 = 'SPRZEDAJ STARY' then begin
    asm
      cmp word ptr [17Eh], -0Ah
      jne L4008
    end;
    WriteLn('SPRZEDAWCA MOWI CI : WYPCHAJ SIE Z TYM MIECZEM');
    WriteLn('ALBO DOBRA KUPIE GO OD CIEBIE ZA 30 MONET');
    asm
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      add ax, 1Eh
      adc dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
      xor ax, ax
      mov word ptr [17Eh], ax
      mov ax, word ptr [182h]
      dec ax
      mov word ptr [182h], ax
    end;
  end;
  L4008:
  if G0564 = 'KUP MALA' then begin
    asm
      cmp word ptr [184h], 0
      jne L406D
      cmp word ptr [21Ch], 0
      jg @L4030
      jl L406D
      cmp word ptr [21Ah], 0Fh
      jb L406D
      @L4030:
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
    end;
    G0184 := -10;
    asm
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 0Fh
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
    end;
    WriteLn('KUPUJESZ !MALA! TARCZA ZA 15 MONET');
  end;
  L406D:
  if G0564 = 'SPRZEDAJ MALA' then begin
    WriteLn('TA TARCZA JEST BAJER,FRAJER KUPIE JA OD CIEBIE ZA 8 MONET');
    asm
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      add ax, 8
      adc dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
      xor ax, ax
      mov word ptr [184h], ax
      mov ax, word ptr [182h]
      dec ax
      mov word ptr [182h], ax
    end;
  end;
end;
procedure TPD_CODE_PREFIX_08;
begin
  asm
    push bp
    mov bp, sp
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  if G0564 = 'LISTA' then begin
    WriteLn('NAZWA                        CENA');
    if G018A = 0 then begin
      WriteLn('FAJKA                      :  480');
    end;
    if G0216 = 0 then begin
      WriteLn('!KOMPLET! UBRAN FIRMY "SYF":   35 ');
    end;
    WriteLn('!KASETA! LIROYA            : 1999 4%');
    WriteLn('GARNITUR Z KOLCAMI(3)      : 1000 2,5%');
  end;
  if G0564 = 'PATRZ POSTER' then begin
    WriteLn('OKAZJA !!! PRZY ZAKUPIE GARNITURU KOMPLET UBRAN GRATIS !!!(ZART)');
  end;
  if (G0564 = 'KUP FAJKA') and (G018A = 0) and (G021A >= 480) then begin
    WriteLn('KUPUJESZ FAJKE ZA 480 MONET');
    G021A := G021A - 480;
    G018A := G018A - 10;
    G0182 := G0182 + 1;
    G018C := G018C + 1;
  end;
  if (G0564 = 'KUP KOMPLET') and (G0216 = 0) and (G021A >= 35) then begin
    WriteLn('KUPUJESZ !KOMPLET! UBRAN FIRMY "SYF" ZA 35 MONET');
    G021A := G021A - 35;
    G0216 := G0216 - 10;
    G0182 := G0182 + 1;
  end;
  if (G0564 = 'SPRZEDAJ KOMPLET') and (G0216 <= -10) and (G0264 <> 'SYF') then begin
    WriteLn('SPRZEDAJESZ !KOMPLET! UBRAN FIRMY "SYF" ZA 15 MONET');
    G021A := G021A + 15;
    G0216 := G0216 + 10;
    G0182 := G0182 - 1;
  end;
  if (G0564 = 'SPRZEDAJ FAJKA') and (G018A = -10) then begin
    WriteLn('SPRZEDAJESZ FAJKE ZA 120 MONET');
    G021A := G021A + 120;
    G018A := G018A + 10;
    G0182 := G0182 - 1;
    G018C := G018C - 1;
  end;
  if (G0564 = 'KUP KASETA') and (G021A >= 1999) then begin
    WriteLn('KUPUJESZ KASETE LIROYA - L JAK LIROY ZA 1999 MONET');
    G021A := G021A - 1999;
    G022E := G022E - 10;
    G01C2 := G01C2 - 8;
    G0664 := G0664 + 5;
    G0190 := G0190 + 1;
    G0182 := G0182 + 1;
  end;
  if (G0564 = 'KUP GARNITUR') and (G021A >= 1000) then begin
    WriteLn('KUPUJESZ GARNITUR Z KOLCAMI ZA JEDYNE 1000 $');
    G021A := G021A - 1000;
    G0222 := G0222 - 10;
    G0182 := G0182 + 1;
  end;
  if (G0564 = 'SPRZEDAJ GARNITUR') and (G0264 <> 'GARNITUR') then begin
    WriteLn('SPRZEDAJESZ GARNITUR Z KOLCAMI ZA JEDYNE 500 $');
    G021A := G021A + 500;
    G0222 := G0222 + 10;
    G0182 := G0182 - 1;
  end;
  if (G0564 = 'SPRZEDAJ KASETA') and (G022E < 0) then begin
    WriteLn('SPRZEDAJESZ KASETE LIROYA - L JAK LIROY ZA 1000 MONET');
    G021A := G021A + 1000;
    G022E := G022E + 10;
    G01C2 := G01C2 + 8;
    G0664 := G0664 - 5;
    G0190 := G0190 - 1;
    G0182 := G0182 - 1;
  end;
  asm
    pop bp
  end;
end;
procedure TPD_CODE_PREFIX_09;
label L4C3C, L4CA8, L4D14, L4D77, L4DD0, L4E31;
begin
  asm
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  if G0564 = 'LISTA' then begin
    WriteLn('NAZWA                  CENA');
    WriteLn('MALA BUTELKA MANY       :   20');
    WriteLn('SREDNIA BUTELKA MANY    :   40');
    WriteLn('SPORA BUTELKA MANY      :   80');
    WriteLn('LISTEK SZCZESCIA        :  820 3%');
    WriteLn('PIERSCIONEK ZARECZYNOWY : 1800 N/A');
    WriteLn('PIGULKA TRANSPORTUJACA  :  235 ');
    WriteLn('SCROLL POROWNYWANIE     :   40 ');
  end;
  if G0564 = 'KUP MALA BUTELKA MANY' then begin
    asm
      cmp word ptr [21Ch], 0
      jg @L4BFC
      jl L4C3C
      cmp word ptr [21Ah], 0Fh
      jb L4C3C
      @L4BFC:
    end;
    WriteLn('KUPUJESZ MALA BUTELKA MANY ZA 20 MONET ( AHHHH TA INFLACJA ) ');
    asm
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 14h
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
      mov ax, word ptr [192h]
      sub ax, 0Ah
      mov word ptr [192h], ax
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
    end;
  end;
  L4C3C:
  if G0564 = 'KUP LISTEK' then begin
    asm
      cmp word ptr [21Ch], 0
      jg @L4C5E
      jl L4CA8
      cmp word ptr [21Ah], 334h
      jb L4CA8
      @L4C5E:
    end;
    WriteLn('KUPUJESZ LISTEK KTORY PRZYNOSCI SZCZESCIE ZA 820 KESZU');
    asm
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 33Eh
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
      mov al, byte ptr [25Bh]
      cbw
      sub ax, 0Ah
      mov byte ptr [25Bh], al
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
      mov ax, word ptr [1AEh]
      add ax, 28h
      mov word ptr [1AEh], ax
    end;
  end;
  L4CA8:
  if G0564 = 'SPRZEDAJ LISTEK' then begin
    asm
      cmp word ptr [21Ch], 0
      jg @L4CCA
      jl L4D14
      cmp word ptr [21Ah], 334h
      jb L4D14
      @L4CCA:
    end;
    WriteLn('SPRZEDAJESZ LISTEK ZA 400 !!! CIESZ SIE');
    asm
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      add ax, 190h
      adc dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
      mov al, byte ptr [25Bh]
      cbw
      add ax, 0Ah
      mov byte ptr [25Bh], al
      mov ax, word ptr [182h]
      dec ax
      mov word ptr [182h], ax
      mov ax, word ptr [1AEh]
      sub ax, 28h
      mov word ptr [1AEh], ax
    end;
  end;
  L4D14:
  if G0564 = 'KUP PIGULKA TRANSPORTUJACA' then begin
    asm
      cmp word ptr [21Ch], 0
      jg @L4D36
      jl L4D77
      cmp word ptr [21Ah], 0EBh
      jb L4D77
      @L4D36:
    end;
    WriteLn('KUPUJESZ PIGULKE TRANSPORTUJACA ZA 235 MONET');
    asm
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 0EBh
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
      mov al, byte ptr [257h]
      cbw
      sub ax, 0Ah
      mov byte ptr [257h], al
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
    end;
  end;
  L4D77:
  if G0564 = 'SPRZEDAJ PIGULKA TRANSPORTUJACA' then begin
    asm
      cmp byte ptr [257h], 0Ah
      jg L4DD0
    end;
    WriteLn('SPRZEDAWCA KUPUJE OD CIEBIE PIGULKE ZA 170 MONET');
    asm
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      add ax, 0AAh
      adc dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
      mov al, byte ptr [257h]
      cbw
      add ax, 0Ah
      mov byte ptr [257h], al
      mov ax, word ptr [182h]
      dec ax
      mov word ptr [182h], ax
    end;
  end;
  L4DD0:
  if G0564 = 'KUP SCROLL POROWNYWANIE' then begin
    asm
      cmp word ptr [21Ch], 0
      jg @L4DF1
      jl L4E31
      cmp word ptr [21Ah], 27h
      jbe L4E31
      @L4DF1:
    end;
    WriteLn('SPRZEDAWCA SPRZEDAJE CI SCROLL ZA 40 MONET');
    asm
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      sub ax, 28h
      sbb dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
      mov ax, word ptr [230h]
      sub ax, 0Ah
      mov word ptr [230h], ax
      mov ax, word ptr [182h]
      inc ax
      mov word ptr [182h], ax
    end;
  end;
  L4E31:
  if G0564 = 'SPRZEDAJ SCROLL POROWNYWANIE' then begin
    asm
      cmp word ptr [230h], 0
      db 7Dh, 40h
    end;
    WriteLn('SPRZEDAWCA KUPUJE OD CIEBIE SCROLL ZA NEDZNE 18 MONET');
    asm
      mov ax, word ptr [21Ah]
      mov dx, word ptr [21Ch]
      add ax, 12h
      adc dx, 0
      mov word ptr [21Ah], ax
      mov word ptr [21Ch], dx
      mov ax, word ptr [230h]
      add ax, 0Ah
      mov word ptr [230h], ax
      mov ax, word ptr [182h]
      dec ax
      mov word ptr [182h], ax
    end;
  end;
end;
procedure TPD_CODE_PREFIX_0A;
label L4F89, L501A, L5046, L5072, L509E, L50CA, L50F6, L5122, L5153;
begin
  asm
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  if G0564 = 'ZABIJ DZIECKO' then begin
    asm
      mov al, byte ptr [24Ch]
      cbw
      cmp ax, word ptr [1D6h]
      jne L4F89
      db 9Ah, 77h, 0Fh, 9Dh, 12h
      cmp word ptr [1B0h], 1
      jge L4F89
      mov byte ptr [24Ch], 0
    end;
  end;
  L4F89:
  if G0564 = 'ZABIJ DZIADEK' then begin
    asm
      mov al, byte ptr [253h]
      cbw
      cmp ax, word ptr [1D6h]
      jne L501A
      db 9Ah, 77h, 0Fh, 9Dh, 12h
      cmp word ptr [1B0h], 1
      jge L501A
      mov byte ptr [253h], 0
    end;
    G019E := Random(100);
    asm
      cmp word ptr [19Eh], 5
      jge L501A
      cmp word ptr [18Ah], 0
      jne L501A
    end;
    WriteLn('WYCIAGASZ FAJKE Z UST DZIADKA ');
    WriteLn('TEN PRZEDMIOT JEST UNIQE 5%');
    asm
      mov ax, word ptr [18Ah]
      sub ax, 0Ah
      mov word ptr [18Ah], ax
      mov ax, word ptr [18Ch]
      inc ax
      mov word ptr [18Ch], ax
    end;
  end;
  L501A:
  if G0564 = 'ZABIJ WARIAT' then begin
    asm
      mov al, byte ptr [24Dh]
      cbw
      cmp ax, word ptr [1D6h]
      jne L5046
      db 9Ah, 90h, 10h, 9Dh, 12h
      cmp word ptr [1B0h], 1
      jge L5046
      mov byte ptr [24Dh], 0
    end;
  end;
  L5046:
  if G0564 = 'ZABIJ SLUCHACZ' then begin
    asm
      mov al, byte ptr [24Eh]
      cbw
      cmp ax, word ptr [1D6h]
      jne L5072
      db 9Ah, 90h, 10h, 9Dh, 12h
      cmp word ptr [1B0h], 1
      jge L5072
      mov byte ptr [24Eh], 0
    end;
  end;
  L5072:
  if G0564 = 'ZABIJ CZLOWIEK' then begin
    asm
      mov al, byte ptr [250h]
      cbw
      cmp ax, word ptr [1D6h]
      jne L509E
      db 9Ah, 90h, 10h, 9Dh, 12h
      cmp word ptr [1B0h], 1
      jge L509E
      mov byte ptr [250h], 0
    end;
  end;
  L509E:
  if G0564 = 'ZABIJ FAN' then begin
    asm
      mov al, byte ptr [24Fh]
      cbw
      cmp ax, word ptr [1D6h]
      jne L50CA
      db 9Ah, 90h, 10h, 9Dh, 12h
      cmp word ptr [1B0h], 1
      jge L50CA
      mov byte ptr [24Fh], 0
    end;
  end;
  L50CA:
  if G0564 = 'ZABIJ REPORTER' then begin
    asm
      mov al, byte ptr [256h]
      cbw
      cmp ax, word ptr [1D6h]
      jne L50F6
      db 9Ah, 90h, 10h, 9Dh, 12h
      cmp word ptr [1B0h], 1
      jge L50F6
      mov byte ptr [256h], 0
    end;
  end;
  L50F6:
  if G0564 = 'ZABIJ POLICJANT' then begin
    asm
      mov al, byte ptr [251h]
      cbw
      cmp ax, word ptr [1D6h]
      jne L5122
      db 9Ah, 0B2h, 11h, 9Dh, 12h
      cmp word ptr [1B0h], 1
      jge L5122
      mov byte ptr [251h], 0
    end;
  end;
  L5122:
  if G0564 = 'ZABIJ GORYL' then begin
    asm
      mov al, byte ptr [254h]
      cbw
      cmp ax, word ptr [1D6h]
      jne L5153
      db 9Ah, 0B2h, 11h, 9Dh, 12h
      cmp word ptr [1B0h], 1
      jge @L514E
      mov byte ptr [254h], 0
      @L514E:
      db 9Ah, 0E9h, 2Dh, 9Dh, 12h
    end;
  end;
  L5153:
  if G0564 = 'ZABIJ OCHRONIARZ' then begin
    asm
      mov al, byte ptr [252h]
      cbw
      cmp ax, word ptr [1D6h]
      db 75h, 16h
      db 9Ah, 0B2h, 11h, 9Dh, 12h
      cmp word ptr [1B0h], 1
      jge @L517F
      mov byte ptr [252h], 0
      @L517F:
      db 9Ah, 0E9h, 2Dh, 9Dh, 12h
    end;
  end;
end;
procedure TPD_CODE_PREFIX_0B;
label L520A, L5247, L5284, L52C1, L5305;
begin
  asm
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
    cmp word ptr [1D4h], 190h
    jl L520A
    cmp word ptr [6Ch], 0
    jne L520A
    cmp word ptr [18Eh], 14h
    jge L520A
  end;
  WriteLn('###################!!!CHECKPOINT!!!#########################');
  G006C := 1;
  asm
    db 9Ah, 0FAh, 00h, 9Dh, 12h
  end;
  L520A:
  asm
    cmp word ptr [1D4h], 0B4h
    jl L5247
    cmp word ptr [6Ch], 0
    jne L5247
    cmp word ptr [18Eh], 8
    jge L5247
  end;
  WriteLn('###################!!!CHECKPOINT!!!#########################');
  G006C := 1;
  asm
    db 9Ah, 0FAh, 00h, 9Dh, 12h
  end;
  L5247:
  asm
    cmp word ptr [1D4h], 168h
    jl L5284
    cmp word ptr [6Ch], 1
    jne L5284
    cmp word ptr [18Eh], 8
    jge L5284
  end;
  WriteLn('###################!!!CHECKPOINT!!!#########################');
  G006C := 2;
  asm
    db 9Ah, 0FAh, 00h, 9Dh, 12h
  end;
  L5284:
  asm
    cmp word ptr [1D4h], 21Ch
    jl L52C1
    cmp word ptr [6Ch], 2
    jne L52C1
    cmp word ptr [18Eh], 8
    jge L52C1
  end;
  WriteLn('###################!!!CHECKPOINT!!!#########################');
  G006C := 3;
  asm
    db 9Ah, 0FAh, 00h, 9Dh, 12h
  end;
  L52C1:
  asm
    cmp word ptr [1D4h], 12Ch
    jl L5305
    cmp word ptr [6Ch], 0
    jne L5305
    cmp word ptr [18Eh], 7
    jle L5305
    cmp word ptr [18Eh], 0Dh
    jge L5305
  end;
  WriteLn('###################!!!CHECKPOINT!!!#########################');
  G006C := 1;
  asm
    db 9Ah, 0FAh, 00h, 9Dh, 12h
  end;
  L5305:
  asm
    cmp word ptr [1D4h], 1F4h
    db 7Ch, 3Ch
    cmp word ptr [6Ch], 1
    db 75h, 35h
    cmp word ptr [18Eh], 7
    db 7Eh, 2Eh
    cmp word ptr [18Eh], 0Dh
    db 7Dh, 27h
  end;
  WriteLn('###################!!!CHECKPOINT!!!#########################');
  G006C := 2;
  asm
    db 9Ah, 0FAh, 00h, 9Dh, 12h
  end;
end;
procedure TPD_CODE_PREFIX_0C;
label L54F2;
begin
  asm
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
    cmp word ptr [1D6h], 2
    je @L549E
    db 0E9h, 0B2h, 01h
    @L549E:
  end;
  WriteLn('JESTES W POKOJU GDZIE RAMBO TRENUJE SWYCH UCZNOW ');
  WriteLn('WSZ'#168'DZIE S'#164' PRZEDMIOTY DO R'#224#189'NYCH RODZAJI '#143'WICZE'#227);
  WriteLn('NO A POZA TYM NA SCIANIE JEST!!! PLAKAT!!!!');
  L54F2:
  Write(G019C, '%.', G01D4, '>');
  ReadLn(G0564);
  if G0564 = 'MODE' then begin
    asm
      db 9Ah, 14h, 31h, 9Dh, 12h
    end;
  end;
  if G0564 = 'EXIT' then begin
    WriteLn('DOSTEPNE WYJSCIA:');
    WriteLn('ZACHOD-POK'#224'J CENTRALNY');
  end;
  if G0564 <> 'WYJSCIE' then begin
    if G0564 = 'ZACHOD' then begin
      G01D6 := 1;
    end;
    if G0564 = 'PATRZ PLAKAT' then begin
      WriteLn(#169' NA PLAKACIE PISZE:');
      WriteLn('ABY TRENOWA'#143' U'#189'YJ KOM'#168'DY TRENUJ RAZEM Z ');
      WriteLn('SILA , ZRECZNOSC  LUB MADROSC ');
    end;
    asm
      db 9Ah, 0B5h, 07h, 9Dh, 12h
      cmp word ptr [1D6h], 2
      db 75h, 03h
      jmp L54F2
    end;
  end;
end;
procedure TPD_CODE_PREFIX_0D;
label L5786;
begin
  asm
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
    cmp word ptr [1D6h], 3
    je @L5732
    db 0E9h, 2Eh, 01h
    @L5732:
  end;
  WriteLn('ZSZEDLES NA DOL GDZIE TRENUJE SIE MEDYTUJAC');
  WriteLn('NA SRODKU NA WIELKI MATERAC PRZEZNACZONY DO MEDYTACJI');
  WriteLn('NA SCIANCE JEST PIEKNIUTKI PLAKAT');
  L5786:
  Write(G019C, '%.', G01D4, '>');
  ReadLn(G0564);
  if G0564 = 'MODE' then begin
    asm
      db 9Ah, 14h, 31h, 9Dh, 12h
    end;
  end;
  if G0564 = 'EXIT' then begin
    WriteLn('DOSTEPNE WYJSCIE-GORA-HALA GLOWNA MUD SZKOLE ');
  end;
  if G0564 = 'WYJSCIE' then begin
    asm
      db 0EBh, 24h
    end;
  end;
  if G0564 = 'GORA' then begin
    G01D6 := 1;
  end;
  asm
    call TPD_CODE_PREFIX_03
    cmp word ptr [1D6h], 3
    jne @L5860
    jmp L5786
    @L5860:
  end;
end;
procedure TPD_CODE_PREFIX_0E;
label L5965;
begin
  asm
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  WriteLn('JESTES W MALUTKIM POKOJU ALE WIDZISZ WYJSCIA W DWIE STRONY ');
  WriteLn('SKADS SLYSZYSZ DZIWNE NIEPOKOJACE WRZASKI');
  L5965:
  Write(G019C, '%.', G01D4, '>');
  ReadLn(G0564);
  if G0564 = 'MODE' then begin
    asm
      db 9Ah, 14h, 31h, 9Dh, 12h
    end;
  end;
  if G0564 = 'EXIT' then begin
    WriteLn('DOSTEPNE WYJSCIA:');
    WriteLn('DOL-MUD SZKOLA (2)');
    WriteLn('GORA-KLATKI PELNE GAJDY');
  end;
  if G0564 = 'WYJSCIE' then begin
    asm
      db 0EBh, 38h
    end;
  end;
  if G0564 = 'DOL' then begin
    G01D6 := 5;
  end;
  if G0564 = 'GORA' then begin
    G01D6 := 11;
  end;
  asm
    cmp word ptr [1D6h], 9
    jne @L5A8B
    jmp L5965
    @L5A8B:
  end;
end;
procedure TPD_CODE_PREFIX_0F;
label L5CAC, L5EF8, L5EFD, L5F07;
begin
  asm
    push bp
    mov bp, sp
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
    cmp word ptr [1D6h], 0Ch
    je @L5C4A
    jmp L5F07
    @L5C4A:
  end;
  WriteLn('TEN POKOJ JEST CALY OBRYZGANY KRWIA NA SCIANACH FLAKI I MOZGI LODZKIE ');
  if G0058 = 12 then begin
    WriteLn('POTWOR - CIENIAS STOI NA 1 NODZE POD SCIANA');
  end;
  if G0058 = 0 then begin
    WriteLn('PAROJACE WNETRZNOSCI POTWORA SA ROZWLECZONE DOOKOLA');
  end;
    L5CAC:
  Write(G019C, '%.', G01D4, '>');
  ReadLn(G0564);
  if G0564 = 'EXIT' then begin
    WriteLn('DOSTEPNE WYJSCIA:');
    WriteLn('ZACHOD-KLATKI PELNE GAJDY');
  end;
  if G0564 = 'MODE' then begin
    asm
      db 9Ah, 14h, 31h, 9Dh, 12h
    end;
  end;
  if G0564 <> 'WYJSCIE' then begin
    if G0564 = 'ZACHOD' then begin
      G01D6 := 11;
    end;
    if G0564 = 'ZABIJ POTWOR' then begin
      asm
        cmp word ptr [58h], 0Ch
        je @L5DB4
        jmp L5EFD
        @L5DB4:
      end;
      G01B0 := 20;
      G01B8 := 3;
      G01B6 := 3;
      asm
        db 9Ah, 0A6h, 44h, 9Dh, 12h
        cmp word ptr [1D2h], 0
        je @L5DD5
        jmp L5EF8
        @L5DD5:
      end;
      G0058 := 0;
      G0212 := Random(10);
      WriteLn('WYCIAGASZ ', G0212, ' MONET Z CIALA POTWORA');
      G021A := G021A + G0212;
      if G017E = 0 then begin
        G019E := Random(20);
        if G019E < 4 then begin
          G017E := G01D6;
          WriteLn('WYCIAGASZ STARY ZARDZEWIALY MIECZ Z CIALA POTWORA');
          G0066 := 500;
        end;
      end;
      if G0184 = 0 then begin
        G019E := Random(20);
        if G019E < 4 then begin
          G0184 := G01D6;
          WriteLn('WYCIAGASZ ZWYKLA MALA TARCZA Z CIALA POTWORA');
          G0068 := 300;
        end;
      end;
      if G0186 = 0 then begin
        G019E := Random(20);
        if G019E < 6 then begin
          G0186 := G01D6;
          WriteLn('WYCIAGASZ ZAKRWAWIONE SERCE Z CIALA POTWORA');
          G006A := 50;
        end;
      end;
      goto L5EFD;
      L5EF8:
      G01D2 := 0;
    end;
    L5EFD:
    if G01D6 = 12 then begin
      goto L5CAC;
    end;
  end;
    L5F07:
  asm
    pop bp
  end;
end;
procedure TPD_CODE_PREFIX_10;
label L6929, L6AE6, L6B11, L6C40, L6C6B, L6DCD, L6E14, L6F76, L6FBD, L70EC, L7117, L7246, L72AB,
  L72D3, L745C, L74B8, L7504, L754B, L76C3, L7728, L7874, L78DC, L7928, L798B, L7AB7, L7AFE, L7C2A,
  L7C71;
begin
  asm
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
    cmp word ptr [1D6h], 3Dh
    je @L68D0
    jmp L6AE6
    @L68D0:
  end;
  WriteLn('KIEDY PODSZEDLES BLIZEJ ZBARANIALES - TO SALA KONCERTOWA !!!');
  WriteLn('WOKOLO TLUMY SLUCHAJA MUZYKI , DZIWNA TO MUZYKA - WLASCIWIE SAME SLOWA');
  WriteLn('!!!!!!!!!NA SCIANIE JEST PLAKAT !!!!!!!!!!!!!!!');
  asm
    db 9Ah, 67h, 34h, 9Dh, 12h
  end;
  L6929:
  Write(G019C, '%.', G01D4, '>');
  ReadLn(G0564);
  if G0564 = 'MODE' then begin
    asm
      db 9Ah, 14h, 31h, 9Dh, 12h
    end;
  end;
  if G0564 = 'EXIT' then begin
    WriteLn('DOSTEPNE WYJSCIA:');
    WriteLn('ZACHOD-DOLINA ROZRYWEK');
    WriteLn('POLNOC-TLUM');
    WriteLn('POLODNIE-TLUM');
  end;
  asm
    db 0E8h, 30h, 0E5h
  end;
  if G0564 <> 'WYJSCIE' then begin
    if G0564 = 'ZACHOD' then begin
      G01D6 := 60;
    end;
    if G0564 = 'POLNOC' then begin
      G01D6 := 63;
    end;
    if G0564 = 'POLODNIE' then begin
      G01D6 := 62;
    end;
    if G0564 = 'WSCHOD' then begin
      G01D6 := 64;
    end;
    if G0564 = 'PATRZ PLAKAT' then begin
      WriteLn(' NA PLAKACIE PISZE :');
      WriteLn('20 X 98 r KONCERT LIROYA - ZAPRASZAMY WSZYSTKICH  ');
    end;
    asm
      cmp word ptr [1D6h], 3Dh
      jne L6AE6
      jmp L6929
    end;
    L6AE6:
    asm
      cmp word ptr [1D6h], 3Eh
      je @L6AF0
      jmp L6C40
      @L6AF0:
    end;
    WriteLn('NA BRZEGACH TLUM JEST MNIEJSZY , MIMO TO UCZUCIE SCISKU IRYTUJE CIE');
    asm
      db 9Ah, 67h, 34h, 9Dh, 12h
    end;
    L6B11:
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLNOC-TLUM');
      WriteLn('WSCHOD-TLUM');
    end;
    asm
      db 0E8h, 5Fh, 0E3h
    end;
    if G0564 <> 'WYJSCIE' then begin
      if G0564 = 'POLNOC' then begin
        G01D6 := 61;
      end;
      if G0564 = 'WSCHOD' then begin
        G01D6 := 65;
      end;
      asm
        cmp word ptr [1D6h], 3Eh
        jne L6C40
        jmp L6B11
      end;
      L6C40:
      asm
        cmp word ptr [1D6h], 3Fh
        je @L6C4A
        jmp L6DCD
        @L6C4A:
      end;
      WriteLn('NA BRZEGACH TLUM JEST RZADSZY , BOISZ SIE POMYSLEC CO SIE DZIEJE W SRODKU');
      asm
        db 9Ah, 67h, 34h, 9Dh, 12h
      end;
      L6C6B:
      Write(G019C, '%.', G01D4, '>');
      ReadLn(G0564);
      asm
        db 9Ah, 37h, 91h, 9Dh, 12h
      end;
      if G0564 = 'MODE' then begin
        asm
          db 9Ah, 14h, 31h, 9Dh, 12h
        end;
      end;
      if G0564 = 'EXIT' then begin
        WriteLn('DOSTEPNE WYJSCIA:');
        WriteLn('POLODNIE-TLUM');
        WriteLn('WSCHOD-TLUM');
        WriteLn('POLNOC-PIWIARNIA');
      end;
      asm
        db 0E8h, 0E9h, 0E1h
      end;
      if G0564 <> 'WYJSCIE' then begin
        if G0564 = 'POLODNIE' then begin
          G01D6 := 61;
        end;
        if G0564 = 'WSCHOD' then begin
          G01D6 := 66;
        end;
        if G0564 = 'POLNOC' then begin
          G01D6 := 67;
        end;
        asm
          cmp word ptr [1D6h], 3Fh
          jne L6DCD
          jmp L6C6B
        end;
        L6DCD:
        asm
          cmp word ptr [1D6h], 40h
          je @L6DD7
          jmp L6F76
          @L6DD7:
        end;
        WriteLn('JESTES W SRODKU TLUMU A DO TEGO PRZY BALUSTRADKACH-CO ZA TLOK');
        WriteLn('NIE MOZNA ODDYCHAC W TAKIM TLUMIE - LEPIEJ SZYBKO Z TAD IDZ');
        asm
          db 9Ah, 67h, 34h, 9Dh, 12h
        end;
        L6E14:
        Write(G019C, '%.', G01D4, '>');
        ReadLn(G0564);
        asm
          db 9Ah, 37h, 91h, 9Dh, 12h
        end;
        if G0564 = 'MODE' then begin
          asm
            db 9Ah, 14h, 31h, 9Dh, 12h
          end;
        end;
        if G0564 = 'EXIT' then begin
          WriteLn('DOSTEPNE WYJSCIA:');
          WriteLn('ZACHOD-TLUM');
          WriteLn('POLNOC-TLUM');
          WriteLn('POLODNIE-TLUM');
        end;
        asm
          db 0E8h, 40h, 0E0h
        end;
        if G0564 <> 'WYJSCIE' then begin
          if G0564 = 'POLNOC' then begin
            G01D6 := 66;
          end;
          if G0564 = 'ZACHOD' then begin
            G01D6 := 61;
          end;
          if G0564 = 'POLODNIE' then begin
            G01D6 := 65;
          end;
          asm
            cmp word ptr [1D6h], 40h
            jne L6F76
            jmp L6E14
          end;
          L6F76:
          asm
            cmp word ptr [1D6h], 41h
            je @L6F80
            jmp L70EC
            @L6F80:
          end;
          WriteLn('JESTES Z BOKU ALE PRZY BALUSTRADKACH LUDZIE WPYCHAJA CIE NA TE BALUSTRADKI');
          WriteLn('NIE MOZNA ODDYCHAC W TAKIM TLUMIE - LEPIEJ SZYBKO Z TAD IDZ');
          asm
            db 9Ah, 67h, 34h, 9Dh, 12h
          end;
          L6FBD:
          Write(G019C, '%.', G01D4, '>');
          ReadLn(G0564);
          asm
            db 9Ah, 37h, 91h, 9Dh, 12h
          end;
          if G0564 = 'MODE' then begin
            asm
              db 9Ah, 14h, 31h, 9Dh, 12h
            end;
          end;
          if G0564 = 'EXIT' then begin
            WriteLn('DOSTEPNE WYJSCIA:');
            WriteLn('ZACHOD-TLUM');
            WriteLn('POLNOC-TLUM');
          end;
          asm
            db 0E8h, 0B3h, 0DEh
          end;
          if G0564 <> 'WYJSCIE' then begin
            if G0564 = 'POLNOC' then begin
              G01D6 := 64;
            end;
            if G0564 = 'ZACHOD' then begin
              G01D6 := 62;
            end;
            asm
              cmp word ptr [1D6h], 41h
              jne L70EC
              jmp L6FBD
            end;
            L70EC:
            asm
              cmp word ptr [1D6h], 42h
              je @L70F6
              jmp L7246
              @L70F6:
            end;
            WriteLn('JESTES PRZY BALUSTRADKACH-NIE BEDE SIE ROZWODZIL JAK CI JEST CIASNO');
            asm
              db 9Ah, 67h, 34h, 9Dh, 12h
            end;
            L7117:
            Write(G019C, '%.', G01D4, '>');
            ReadLn(G0564);
            asm
              db 9Ah, 37h, 91h, 9Dh, 12h
            end;
            if G0564 = 'MODE' then begin
              asm
                db 9Ah, 14h, 31h, 9Dh, 12h
              end;
            end;
            if G0564 = 'EXIT' then begin
              WriteLn('DOSTEPNE WYJSCIA:');
              WriteLn('ZACHOD-TLUM');
              WriteLn('POLODNIE-TLUM');
            end;
            asm
              db 0E8h, 59h, 0DDh
            end;
            if G0564 <> 'WYJSCIE' then begin
              if G0564 = 'POLODNIE' then begin
                G01D6 := 64;
              end;
              if G0564 = 'ZACHOD' then begin
                G01D6 := 63;
              end;
              asm
                cmp word ptr [1D6h], 42h
                jne L7246
                jmp L7117
              end;
              L7246:
              asm
                cmp word ptr [1D6h], 43h
                je @L7250
                jmp L7504
                @L7250:
              end;
              WriteLn('JESTES W PIWIARNI - WOKOLO CIEBIE UNOSI SIE ZAPACH PIWA , TY NIE PIJASZ PIWA');
              WriteLn('TY PIJASZ JABOLA !!! , NIE REZYGNUJAC ZE SWYCH PRZYZWYCZAJEN ROZGLADASZ SIE:');
              asm
                cmp word ptr [67Ah], 43h
                jne L72AB
              end;
              WriteLn('I WIDZISZ MINI-BARMANA SPIESZACEGO SIE ABY PODAC WSZYSTKIM NAWARZONE PIWO');
              L72AB:
              asm
                cmp word ptr [67Ch], 43h
                db 75h, 1Ch
              end;
              WriteLn('I WIDZISZ GRUBASA KTORY PO WYPICIU 18 PIW WYRAZNIE MA PEWNE OBJAWY SPICIA');
              asm
                db 9Ah, 67h, 34h, 9Dh, 12h
              end;
              L72D3:
              Write(G019C, '%.', G01D4, '>');
              ReadLn(G0564);
              asm
                db 9Ah, 37h, 91h, 9Dh, 12h
              end;
              if G0564 = 'MODE' then begin
                asm
                  db 9Ah, 14h, 31h, 9Dh, 12h
                end;
              end;
              if G0564 = 'EXIT' then begin
                WriteLn('DOSTEPNE WYJSCIA:');
                WriteLn('WSCHOD-WEJSCIE NA ESTRADE');
                WriteLn('POLODNIE-TLUM');
              end;
              asm
                db 0E8h, 9Dh, 0DBh
              end;
              if G0564 = 'ZABIJ MINI-BARMAN' then begin
                asm
                  cmp word ptr [67Ah], 43h
                  je @L73D4
                  db 0E9h, 88h, 00h
                  @L73D4:
                end;
                WriteLn('---------------  ROUND ONE --------------------');
                WriteLn('----------------  FIGHT -----------------------');
                asm
                  db 9Ah, 46h, 16h, 9Dh, 12h
                  cmp word ptr [19Ch], 0
                  jle L745C
                  xor ax, ax
                  mov word ptr [67Ah], ax
                end;
                G019E := Random(100);
                asm
                  cmp word ptr [19Eh], 0Fh
                  jge L745C
                end;
                WriteLn('Z CIALA MINI-BARMANA WYCIAGASZ NAPOJ BOGOW : PIWO !!!');
                asm
                  mov ax, word ptr [7Ch]
                  sub ax, 0Ah
                  mov word ptr [7Ch], ax
                  mov ax, word ptr [182h]
                  inc ax
                  mov word ptr [182h], ax
                end;
              end;
              L745C:
              if G0564 = 'ZABIJ GRUBAS' then begin
                asm
                  cmp word ptr [67Ch], 43h
                  jne L74B8
                  db 9Ah, 46h, 16h, 9Dh, 12h
                  cmp word ptr [19Ch], 0
                  jle L74B8
                  xor ax, ax
                  mov word ptr [67Ch], ax
                  cmp word ptr [19Eh], 0Fh
                  jge L74B8
                end;
                WriteLn('Z CIALA GRUBASA WYCIAGASZ NAPOJ BOGOW : PIWO !!!');
                asm
                  mov ax, word ptr [7Ch]
                  sub ax, 0Ah
                  mov word ptr [7Ch], ax
                  mov ax, word ptr [182h]
                  inc ax
                  mov word ptr [182h], ax
                end;
              end;
              L74B8:
              if G0564 <> 'WYJSCIE' then begin
                if G0564 = 'POLODNIE' then begin
                  G01D6 := 63;
                end;
                if G0564 = 'WSCHOD' then begin
                  G01D6 := 68;
                end;
                asm
                  cmp word ptr [1D6h], 43h
                  jne L7504
                  jmp L72D3
                end;
                L7504:
                asm
                  cmp word ptr [1D6h], 44h
                  je @L750E
                  jmp L76C3
                  @L750E:
                end;
                WriteLn('TO JEST WEJSCIE NA SCENE NA KTOREJ TANCZY LIROY - UWAZAJ');
                WriteLn('NA SCIANIE WISI !!!TABLICZKA!!!');
                asm
                  db 9Ah, 67h, 34h, 9Dh, 12h
                end;
                L754B:
                Write(G019C, '%.', G01D4, '>');
                ReadLn(G0564);
                asm
                  db 9Ah, 37h, 91h, 9Dh, 12h
                end;
                if G0564 = 'MODE' then begin
                  asm
                    db 9Ah, 14h, 31h, 9Dh, 12h
                  end;
                end;
                if G0564 = 'EXIT' then begin
                  WriteLn('DOSTEPNE WYJSCIA:');
                  WriteLn('ZACHOD-PIWIARNIA');
                  WriteLn('WSCHOD-SCENA');
                  WriteLn('P.S-HEJ DZIECI JESLI CHCECIE ZOBACZYC TAMTEN SWIAT PODLACZCIE SIE DO 1000 WAT');
                end;
                asm
                  db 0E8h, 09h, 0D9h
                end;
                if G0564 <> 'WYJSCIE' then begin
                  if G0564 = 'ZACHOD' then begin
                    G01D6 := 67;
                  end;
                  if G0564 = 'WSCHOD' then begin
                    G01D6 := 69;
                  end;
                  if G0564 = 'PATRZ TABLICZKA' then begin
                    WriteLn('*** NIE UPOWAZNIONYM WSTEP WZBRONIONY *** ');
                  end;
                  asm
                    cmp word ptr [1D6h], 44h
                    jne L76C3
                    jmp L754B
                  end;
                  L76C3:
                  asm
                    cmp word ptr [1D6h], 45h
                    je @L76CD
                    jmp L7928
                    @L76CD:
                  end;
                  WriteLn('JESTES NA SCENIE , WLASCIWIE TO DOPIERO POCZATEK SCENY');
                  WriteLn('WLASCIWIE JESTES JESZCZE ZA KULISAMI BO WIDZOWIE CIE NIE WIDZA');
                  asm
                    cmp word ptr [67Eh], 45h
                    jne L7728
                  end;
                  WriteLn('D.J PILNUJE ABY WSZYSTKO PRZEBIEGALO ZGODNIE Z PLAYBACKIEM');
                  L7728:
                  Write(G019C, '%.', G01D4, '>');
                  ReadLn(G0564);
                  if G0564 = 'MODE' then begin
                    asm
                      db 9Ah, 14h, 31h, 9Dh, 12h
                    end;
                  end;
                  if G0564 = 'EXIT' then begin
                    WriteLn('DOSTEPNE WYJSCIA:');
                    WriteLn('ZACHOD-WEJSCIE NA SCENE');
                    WriteLn('POLODNIE-SCENA');
                  end;
                  if G0564 = 'ZABIJ D.J' then begin
                    asm
                      cmp word ptr [67Eh], 45h
                      je @L7821
                      jmp L78DC
                      @L7821:
                      db 9Ah, 46h, 16h, 9Dh, 12h
                      cmp word ptr [1B0h], 0
                      jl @L7830
                      jmp L78DC
                      @L7830:
                      xor ax, ax
                      mov word ptr [67Eh], ax
                    end;
                    G019E := Random(100);
                    asm
                      cmp word ptr [19Eh], 19h
                      jge L7874
                    end;
                    WriteLn('WYCIAGASZ SUCHA RACJA Z CIALA D.J-a');
                    asm
                      mov ax, word ptr [1A4h]
                      sub ax, 0Ah
                      mov word ptr [1A4h], ax
                      mov ax, word ptr [182h]
                      inc ax
                      mov word ptr [182h], ax
                    end;
                    L7874:
                    asm
                      cmp word ptr [19Eh], 3
                      jge L78DC
                    end;
                    WriteLn('WYCIAGASZ KASETE LIROYA Z CIALA D.J-a');
                    WriteLn('!!! PRZEDMIOT UNIQE 3% !!!');
                    asm
                      mov ax, word ptr [22Eh]
                      sub ax, 0Ah
                      mov word ptr [22Eh], ax
                      mov ax, word ptr [664h]
                      add ax, 5
                      mov word ptr [664h], ax
                      mov ax, word ptr [1C2h]
                      sub ax, 8
                      mov word ptr [1C2h], ax
                      mov ax, word ptr [182h]
                      inc ax
                      mov word ptr [182h], ax
                      mov ax, word ptr [190h]
                      inc ax
                      mov word ptr [190h], ax
                    end;
                  end;
                  L78DC:
                  if G0564 <> 'WYJSCIE' then begin
                    if G0564 = 'ZACHOD' then begin
                      G01D6 := 68;
                    end;
                    if G0564 = 'POLODNIE' then begin
                      G01D6 := 70;
                    end;
                    asm
                      cmp word ptr [1D6h], 45h
                      jne L7928
                      jmp L7728
                    end;
                    L7928:
                    asm
                      cmp word ptr [1D6h], 46h
                      je @L7932
                      jmp L7AB7
                      @L7932:
                    end;
                    WriteLn('ALL RIGHT JESTES NA SCENIE !!! NA TWOJ WIDOK OCHRONIAZE COS MAMROCZA');
                    WriteLn('TLUMY CIE PRAKTYCZNIE NIE ZAUWAZAJA BO ICH OCZY SKIEROWANE SA NA LIROYA');
                    WriteLn('GDY NAGLE WSROD TLUMU ZAUWAZASZ NIEZLA LALE,JEDNAK ONA KOCHA LIROYA :(');
                    asm
                      db 9Ah, 0FFh, 31h, 9Dh, 12h
                    end;
                    L798B:
                    Write(G019C, '%.', G01D4, '>');
                    ReadLn(G0564);
                    if G0564 = 'MODE' then begin
                      asm
                        db 9Ah, 14h, 31h, 9Dh, 12h
                      end;
                    end;
                    if G0564 = 'EXIT' then begin
                      WriteLn('DOSTEPNE WYJSCIA:');
                      WriteLn('POLNOC-SCENA');
                      WriteLn('POLODNIE-SRODEK SCENY');
                    end;
                    if G0564 <> 'WYJSCIE' then begin
                      if G0564 = 'POLNOC' then begin
                        G01D6 := 69;
                      end;
                      if G0564 = 'POLODNIE' then begin
                        G01D6 := 71;
                      end;
                      asm
                        db 9Ah, 0C7h, 85h, 9Dh, 12h
                        cmp word ptr [1D6h], 46h
                        jne L7AB7
                        jmp L798B
                      end;
                      L7AB7:
                      asm
                        cmp word ptr [1D6h], 47h
                        je @L7AC1
                        jmp L7C2A
                        @L7AC1:
                      end;
                      WriteLn('LUDZIE SIE NA CIEBIE GAPIA , JESTES NA SRODKU SCENY !!! KTOS CI MOWI:');
                      WriteLn('HEY MAN IT,S COOL YEAH! . A TY NA TO: JE JE KUP KUL....');
                      asm
                        db 9Ah, 0FFh, 31h, 9Dh, 12h
                      end;
                      L7AFE:
                      Write(G019C, '%.', G01D4, '>');
                      ReadLn(G0564);
                      if G0564 = 'MODE' then begin
                        asm
                          db 9Ah, 14h, 31h, 9Dh, 12h
                        end;
                      end;
                      if G0564 = 'EXIT' then begin
                        WriteLn('DOSTEPNE WYJSCIA:');
                        WriteLn('POLNOC-SCENA');
                        WriteLn('POLODNIE-SCENA');
                      end;
                      if G0564 <> 'WYJSCIE' then begin
                        if G0564 = 'POLNOC' then begin
                          G01D6 := 70;
                        end;
                        if G0564 = 'POLODNIE' then begin
                          G01D6 := 72;
                        end;
                        asm
                          db 9Ah, 0C7h, 85h, 9Dh, 12h
                          cmp word ptr [1D6h], 47h
                          jne L7C2A
                          jmp L7AFE
                        end;
                        L7C2A:
                        asm
                          cmp word ptr [1D6h], 48h
                          je @L7C34
                          db 0E9h, 35h, 01h
                          @L7C34:
                        end;
                        WriteLn('UFFF PRZEBIEGLES PRZEZ SRODEK SCENY WIEC TREMA CIE JUZ NIE DRECZY');
                        WriteLn('DALEJ PISAC NIE MA O CZYM WIEC MOZESZ MI NASKOCZYC ');
                        asm
                          db 9Ah, 0FFh, 31h, 9Dh, 12h
                        end;
                        L7C71:
                        Write(G019C, '%.', G01D4, '>');
                        ReadLn(G0564);
                        if G0564 = 'MODE' then begin
                          asm
                            db 9Ah, 14h, 31h, 9Dh, 12h
                          end;
                        end;
                        if G0564 = 'EXIT' then begin
                          WriteLn('DOSTEPNE WYJSCIA:');
                          WriteLn('POLNOC-SRODEK SCENY');
                        end;
                        if G0564 = 'WYJSCIE' then begin
                          asm
                            db 0EBh, 26h
                          end;
                        end;
                        if G0564 = 'POLNOC' then begin
                          G01D6 := 71;
                        end;
                        asm
                          db 9Ah, 0C7h, 85h, 9Dh, 12h
                          cmp word ptr [1D6h], 48h
                          db 75h, 03h
                          jmp L7C71
                        end;
                      end;
                    end;
                  end;
                end;
              end;
            end;
          end;
        end;
      end;
    end;
  end;
end;
procedure TPD_CODE_PREFIX_11;
begin
  asm
    push bp
    mov bp, sp
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  ReadLn(G0564);
  Assign(G007E, 'pliki.tpu');
  Reset(G007E);
  Read(G007E, G01AC);
  asm
    mov ax, word ptr [1ACh]
    cwd
    mov cx, 4
    idiv cx
    mov word ptr [1ACh], ax
  end;
  Read(G007E, B024C[16]);
  asm
    mov al, byte ptr [25Ch]
    cbw
    sub ax, 17h
    mov byte ptr [25Ch], al
  end;
  Read(G007E, G017E);
  Read(G007E, G018A);
  Read(G007E, G0188);
  Read(G007E, G0184);
  Read(G007E, G0222);
  Read(G007E, G01D4);
  Read(G007E, G019C);
  asm
    mov ax, word ptr [19Ch]
    cwd
    mov cx, 4
    idiv cx
    mov word ptr [19Ch], ax
  end;
  G019C := G019C - 40;
  Read(G007E, G0180);
  Read(G007E, G0190);
  G0190 := G0190 - 12;
  Read(G007E, G018E);
  G018E := G018E + 24;
  Read(G007E, G018C);
  Read(G007E, G0194);
  Read(G007E, G006C);
  Read(G007E, G0052);
  Read(G007E, G01B2);
  Read(G007E, G021A);
  G021A := G021A div G018C;
  Read(G007E, G0212);
  Read(G007E, G0664);
  Read(G007E, G0062);
  Read(G007E, B024C[17]);
  Read(G007E, G01AE);
  Read(G007E, G0198);
  Read(G007E, G019A);
  Read(G007E, G0196);
  Read(G007E, G0182);
  Read(G007E, G01C2);
  Read(G007E, G0224);
  Read(G007E, G0054);
  Read(G007E, G0218);
  Read(G007E, G0686);
  Read(G007E, G0056);
  Read(G007E, G0058);
  Read(G007E, G068C);
  Read(G007E, G005A);
  Read(G007E, G005C);
  Read(G007E, G005E);
  Read(G007E, G0060);
  Read(G007E, G006E);
  Read(G007E, B024C[12]);
  Read(G007E, G0074);
  Read(G007E, G0076);
  Read(G007E, G0186);
  Read(G007E, G0192);
  Read(G007E, G01A2);
  Read(G007E, G01A4);
  Read(G007E, G01A6);
  Read(G007E, G01A8);
  Read(G007E, G01AA);
  Read(G007E, G01A6);
  Read(G007E, G01A8);
  Read(G007E, G01C4);
  Read(G007E, G01C6);
  Read(G007E, G01C8);
  Read(G007E, G01CA);
  Read(G007E, G01CC);
  Read(G007E, G01CE);
  Read(G007E, G01D0);
  Read(G007E, G01D2);
  Read(G007E, G01D8);
  Read(G007E, G0216);
  Read(G007E, G022E);
  Read(G007E, B024C[11]);
  Read(G007E, G01DA);
  Read(G007E, G01DC);
  Read(G007E, G01DE);
  Read(G007E, G0248);
  Read(G007E, G024A);
  Read(G007E, G01E0);
  Read(G007E, B024C[15]);
  Read(G007E, G0078);
  Read(G007E, B024C[13]);
  Read(G007E, G007C);
  Read(G007E, G0230);
  Read(G007E, G007A);
  Read(G007E, G068A);
  Read(G007E, B024C[22]);
  Read(G007E, B024C[9]);
  ReadLn(G007E, B024C[21]);
  Read(G007E, G0264);
  Close(G007E);
  WriteLn('suckemall:', G0264);
  asm
    pop bp
  end;
end;
procedure TPD_CODE_PREFIX_12;
label L891B, L8BA2;
begin
  asm
    push bp
    mov bp, sp
    xor ax, ax
    db 9Ah, 0CDh, 02h, 71h, 1Ch
  end;
  if (G01D4 >= 700) and (B024C[16] = 1)
    or (G01D4 >= 725) and (B024C[16] = 2)
    or (G01D4 >= 730) and (B024C[16] = 3)
    or (G01D4 >= B024C[16] + 735) and (B024C[16] > 3) and (B024C[16] < 9)
    or (B024C[16] > 8) and (G01D4 >= B024C[16] + 735 + B024C[16]) then begin
    WriteLn('<<<<<<<<<=+=+=+!!!#####ZDOBYLES LEVEL#####!!!+=+=+=<<<<<<<<<<<<<');
    WriteLn('<<<<<<<<<=+=+=+!!!#####ZDOBYLES LEVEL#####!!!+=+=+=<<<<<<<<<<<<<');
    WriteLn('<<<<<<<<<=+=+=+!!!#####ZDOBYLES LEVEL#####!!!+=+=+=<<<<<<<<<<<<<');
    WriteLn('<<<<<<<<<=+=+=+!!!#####ZDOBYLES LEVEL#####!!!+=+=+=<<<<<<<<<<<<<');
    if B024C[16] = 1 then begin
      G01D4 := G01D4 - 725;
    end;
    if B024C[16] = 2 then begin
      G01D4 := G01D4 - 730;
    end;
    if B024C[16] = 3 then begin
      G01D4 := G01D4 - 735;
    end;
    if (B024C[16] > 3) and (B024C[16] < 9) then begin
      G01D4 := G01D4 - 735 - B024C[16];
    end;
    if B024C[16] > 8 then begin
      G01D4 := G01D4 - 2 * B024C[16] - 735;
    end;
    if G018C < 11 then begin
      G0194 := G0194 + 3;
    end;
    if (G018C > 10) and (G018C < 16) then begin
      G0194 := G0194 + 4;
    end;
    if (G018C > 15) and (G018C < 23) then begin
      G0194 := G0194 + 5;
    end;
    if G018C > 22 then begin
      G0194 := G0194 + 6;
    end;
    WriteLn('<<<<<<<<<<<<ZYSKALES ', G0194, ' PRAKTYK >>>>>>>>>>>>>>>');
    if G0190 > 12 then begin
      G0664 := G0664 + 11;
      goto L891B;
    end;
    G0664 := G0664 + 10;
    L891B:
    if G0190 > 16 then begin
      G0664 := G0664 + 1;
    end;
    if G0190 > 21 then begin
      G0664 := G0664 + 1;
    end;
    if (G0190 > 26) and (G018E > 20) then begin
      G0664 := G0664 + 1;
    end;
    WriteLn('<<<<<<<<<<<<ZYSKALES ', G0664, ' MAXIMUM ENERGI >>>>>>>>>>>>>');
    asm
      mov ax, word ptr [1AEh]
      add ax, word ptr [18Ch]
      inc ax
      inc ax
      mov word ptr [1AEh], ax
    end;
    WriteLn('<<<<<<<<<<<<<<ZYSKALES ', G018C + 2, 'MANY >>>>>>>>>>>>>>>>>');
    asm
      mov al, byte ptr [25Ch]
      cbw
      inc ax
      mov byte ptr [25Ch], al
    end;
    G006C := 0;
    asm
      cmp byte ptr [25Ch], 0Ch
      je @L89DF
      jmp L8BA2
      @L89DF:
    end;
    WriteLn('HURRRA TO JUZ DWUNASTY POZIOM , CZAS PODWYZSZYC MAXYMALNE PARAMETRY');
    if G018E >= G0198 then begin
      G0198 := G0198 + 3;
    end;
    if G0190 >= G019A then begin
      G019A := G019A + 3;
    end;
    if G018C >= G0196 then begin
      G0196 := G0196 + 3;
    end;
    if G018E < G0198 then begin
      G0198 := G0198 + 2;
    end;
    if G0190 < G019A then begin
      G019A := G019A + 2;
    end;
    if G018C < G0196 then begin
      G0196 := G0196 + 2;
    end;
    if (G0196 > G0198) and (G0196 > G019A) then begin
      G0196 := G0196 + 3;
    end;
    if (G0198 > G0196) and (G0198 > G019A) then begin
      G0198 := G0198 + 3;
    end;
    if (G019A > G0198) and (G019A > G0196) then begin
      G019A := G019A + 3;
    end;
    if (G019A = G0198) and (G0198 = G0196) then begin
      G019A := G019A + 1;
      G0196 := G0196 + 1;
      G0198 := G0198 + 1;
    end;
    if (G019A > G0196) and (G019A = G0198) then begin
      G0198 := G0198 + 2;
      G019A := G019A + 1;
    end;
    WriteLn(#2#2#2#2#2#2#2#2#2#2#2#2#2#2' MASZ TERAZ ', G0198, ' MAXYMALNIE SILY '#2#2#2#2#2#2#2#2#2#2#2#2#2#2);
    WriteLn(#2#2#2#2#2#2#2#2#2#2#2#2#2#2' MASZ TERAZ ', G019A, ' MAXYMALNIE ZRECZNOSCI '#2#2#2#2#2#2#2#2#2#2#2#2#2#2);
    WriteLn(#2#2#2#2#2#2#2#2#2#2#2#2#2#2' MASZ TERAZ ', G0196, ' MAXYMALNIE MADROSCI '#2#2#2#2#2#2#2#2#2#2#2#2#2#2);
  end;
    L8BA2:
  asm
    pop bp
  end;
end;
procedure TPD_CODE_PREFIX_13;
assembler;
asm
    db 04h, 'EXIT'
    db 04h, 'MODE'
    db 07h, 'WYJSCIE'
    db 08h, 'POLODNIE'
    db 0Ch, 'ZABIJ POTWOR'
    db 06h, 'POLNOC'
    db 03h, 'DOL'
    db 0Ch, 'PATRZ PLAKAT'
    db 04h, 'GORA'
    db 08h, 'WYJSC0IE'
    db 06h, 'ZACHOD'
    db 06h, 'WSCHOD'
    db 05h, 'LISTA'
    db 0Bh, 'ZABIJ PEDAL'
    db 0Ah, 'ZABIJ PARA'
    db 0Ch, 'ZABIJ MACIEK'
    db 0Ah, 'MAM 18 LAT'
    db 0Bh, 'PATRZ NAPIS'
    db 0Dh, 'PATRZ STUDNIA'
    db 0Bh, 'ZABIJ DRZWI'
    db 0Ch, 'DAWAJ KUNSZT'
    db 0Ch, 'PATRZ GARNKI'
    db 11h, 'ROZMAWIAJ STARUCH'
    db 0Dh, 'ZABIJ STARUCH'
    db 10h, 'PATRZ DROGOWSKAZ'
    db 0Fh, 'PATRZ WYWIESZKA'
    db 08h, 'PAMIETAJ'
    db 04h, 'SCAN'
    db 0Bh, 'CZYSC EKRAN'
    db 08h, 'DAWAJ EN'
    db 0Dh, 'ZABIERAJ KASE'
    db 08h, 'USTAW SZ'
    db 07h, 'ZDEJMUJ'
    db 02h, 'JA'
    db 09h, 'ZDOLNOSCI'
    db 09h, 'UZYJ PIWO'
    db 0Ah, 'UZYJ STARY'
    db 0Bh, 'ODLOZ STARY'
    db 09h, 'UZYJ MALA'
    db 0Ah, 'ODLOZ MALA'
    db 05h, 'ZWIEJ'
    db 04h, 'SPIJ'
    db 08h, 'POROWNAJ'
    db 0Ah, 'DAWAJ KASE'
    db 0Dh, 'ODRZUC PACZEK'
    db 0Eh, 'ODRZUC CIASTKO'
    db 12h, 'ODRZUC SUCHA RACJA'
    db 0Ch, 'ODRZUC BULKA'
    db 0Ch, 'ODRZUC CHLEB'
    db 0Bh, 'ODRZUC WEKA'
    db 0Ch, 'ODRZUC SERCE'
    db 0Ch, 'ODRZUC BIGOS'
    db 06h, 'POWROT'
    db 12h, 'UZYJ SCROLL POWROT'
    db 18h, 'UZYJ SCROLL POROWNYWANIE'
    db 03h, 'KOP'
    db 0Dh, 'JESTEM SPEEDE'
    db 0Ch, 'WLACZ POSTAC'
    db 06h, 'UNMODE'
    db 02h, 'UM'
end;
procedure _C0;
label LB521, LB7E8;
begin
  Randomize;
  TPD_CODE_PREFIX_01;
  asm
    db 9Ah, 1Ah, 03h, 0Fh, 1Ch
  end;
  TPD_CODE_PREFIX_0B;
  TPD_CODE_PREFIX_12;
  if G0182 > G0062 then begin
    WriteLn('JESTES OBLADOWANY !!! MASZ O ', G0182 - G0062, ' ZA DUZO');
    WriteLn('TRACISZ ', (G0182 - G0062) * 10, '% ENERGI');
    G019C := G019C - (G0182 - G0062) * 10;
  end;
  if B024C[20] > 0 then begin
    G019E := Random(5);
    WriteLn('JESTES ZATRUTY TRACISZ ', G019E, ' % ENERGI');
    B024C[20] := B024C[20] - 1;
  end;
  if G01D6 = 0 then begin
    asm
      db 9Ah, 8Fh, 04h, 5Dh, 0Fh
    end;
  end;
  if G01D6 = 1 then begin
    asm
      db 9Ah, 0Fh, 09h, 5Dh, 0Fh
    end;
  end;
  if G01D6 = 2 then
    TPD_CODE_PREFIX_0C;
  if G01D6 = 3 then
    TPD_CODE_PREFIX_0D;
  if G01D6 = 4 then begin
    asm
      db 9Ah, 77h, 0Eh, 5Dh, 0Fh
    end;
  end;
  if G01D6 = 5 then begin
    asm
      db 9Ah, 96h, 01h, 5Dh, 0Fh
    end;
  end;
  asm
    db 9Ah, 0BDh, 15h, 5Dh, 0Fh
  end;
  if G01D6 = 9 then
    TPD_CODE_PREFIX_0E;
  if G01D6 = 11 then begin
    asm
      db 9Ah, 91h, 1Ch, 5Dh, 0Fh
    end;
  end;
  if G01D6 = 12 then
    TPD_CODE_PREFIX_0F;
  if G01D6 = 13 then begin
    asm
      db 9Ah, 33h, 12h, 5Dh, 0Fh
    end;
  end;
  asm
    cmp word ptr [1D6h], 0Eh
    je @LB264
    jmp LB521
    @LB264:
  end;
  WriteLn('TEN POKOJ JEST CALY OBRYZGANY KRWIA NA SCIANACH FLAKI I MOZGI LODZKIE ');
  if G005A = 14 then
    WriteLn('ZRECZNY POTWOR SMIGA MIEDZY SCIANAMI');
  if G005A = 0 then
    WriteLn('PAROJACE WNETRZNOSCI POTWORA SMIERDZA DOSYC MOCNO');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLODNIE-KLATKI PELNE GAJDY');
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    asm
      mov di, 564h
      push ds
      push di
      mov di, 8CD8h
      push cs
      push di
      db 9Ah, 0D7h, 09h, 71h, 1Ch
      jne @LB399
      db 0E9h, 29h, 42h
      @LB399:
    end;
    if G0564 = 'POLODNIE' then
      G01D6 := 11;
    if G0564 = 'ZABIJ POTWOR' then begin
      asm
        cmp word ptr [5Ah], 0Eh
        je @LB3CE
        db 0E9h, 49h, 01h
        @LB3CE:
      end;
      G01B0 := 20;
      G01B8 := 30;
      G01B6 := 3;
      asm
        db 9Ah, 0A6h, 44h, 9Dh, 12h
        cmp word ptr [1D2h], 0
        je @LB3EF
        db 0E9h, 23h, 01h
        @LB3EF:
      end;
      G005A := 0;
      G0212 := Random(15);
      WriteLn('WYCIAGASZ ', G0212, ' MONET Z CIALA POTWORA');
      G021A := G021A + G0212;
      if G017E = 0 then begin
        G019E := Random(20);
        if G019E < 7 then begin
          asm
            mov ax, word ptr [1D6h]
            mov word ptr [17Eh], ax
          end;
          WriteLn('WYCIAGASZ STARY ZARDZEWIALY MIECZ Z CIALA POTWORA');
          G0066 := 500;
        end;
      end;
      if G0184 = 0 then begin
        G019E := Random(20);
        if G019E < 7 then begin
          asm
            mov ax, word ptr [1D6h]
            mov word ptr [184h], ax
          end;
          WriteLn('WYCIAGASZ ZWYKLA MALA TARCZA Z CIALA POTWORA');
          G0068 := 300;
        end;
      end;
      if G0186 = 0 then begin
        G019E := Random(20);
        if G019E < 6 then begin
          asm
            mov ax, word ptr [1D6h]
            mov word ptr [186h], ax
          end;
          WriteLn('WYCIAGASZ ZAKRWAWIONE SERCE Z CIALA POTWORA');
          G006A := 50;
        end;
      end;
      asm
        db 0EBh, 05h
      end;
      G01D2 := 0;
    end;
  until G01D6 <> 14;
  LB521:
  asm
    cmp word ptr [1D6h], 0Fh
    je @LB52B
    jmp LB7E8
    @LB52B:
  end;
  WriteLn('TEN POKOJ JEST CALY OBRYZGANY KRWIA NA SCIANACH FLAKI I MOZGI LODZKIE ');
  if G005C = 15 then
    WriteLn('POWOLNY ACZ ODPORNY NA BOL POTWOR SPOKOJNIE LEZY POD SCIANA');
  if G005C = 0 then
    WriteLn('PAROJACE WNETRZNOSCI POTWORA SA ROZWLECZONE DOOKOLA');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLNOC-KLATKI PELNE GAJDY');
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    asm
      mov di, 564h
      push ds
      push di
      mov di, 8CD8h
      push cs
      push di
      db 9Ah, 0D7h, 09h, 71h, 1Ch
      jne @LB660
      db 0E9h, 62h, 3Fh
      @LB660:
    end;
    if G0564 = 'POLNOC' then
      G01D6 := 11;
    if G0564 = 'ZABIJ POTWOR' then begin
      asm
        cmp word ptr [5Ch], 0Fh
        je @LB695
        db 0E9h, 49h, 01h
        @LB695:
      end;
      G01B0 := 40;
      G01B8 := 3;
      G01B6 := 3;
      asm
        db 9Ah, 0A6h, 44h, 9Dh, 12h
        cmp word ptr [1D2h], 0
        je @LB6B6
        db 0E9h, 23h, 01h
        @LB6B6:
      end;
      G005C := 0;
      G0212 := Random(15);
      WriteLn('WYCIAGASZ ', G0212, ' MONET Z CIALA POTWORA');
      G021A := G021A + G0212;
      if G017E = 0 then begin
        G019E := Random(20);
        if G019E < 7 then begin
          asm
            mov ax, word ptr [1D6h]
            mov word ptr [17Eh], ax
          end;
          WriteLn('WYCIAGASZ STARY ZARDZEWIALY MIECZ Z CIALA POTWORA');
          G0066 := 500;
        end;
      end;
      if G0184 = 0 then begin
        G019E := Random(20);
        if G019E < 7 then begin
          asm
            mov ax, word ptr [1D6h]
            mov word ptr [184h], ax
          end;
          WriteLn('WYCIAGASZ ZWYKLA MALA TARCZA Z CIALA POTWORA');
          G0068 := 300;
        end;
      end;
      if G0186 = 0 then begin
        G019E := Random(20);
        if G019E < 6 then begin
          asm
            mov ax, word ptr [1D6h]
            mov word ptr [186h], ax
          end;
          WriteLn('WYCIAGASZ ZAKRWAWIONE SERCE Z CIALA POTWORA');
          G006A := 50;
        end;
      end;
      asm
        db 0EBh, 05h
      end;
      G01D2 := 0;
    end;
  until G01D6 <> 15;
  LB7E8:
  asm
    cmp word ptr [1D6h], 10h
  end;
end;
procedure _C1;
label LBAA1, LC202, LC3E3, LC528, LC66D, LC982, LCAC7, LCDFB, LCFC2, LD1FB, LD41D, LD6C0, LD7F0,
  LD9CA, LDBA4, LDDA8, LDF4C, LE2A1, LE42B, LE599, LE6EB, LF29B, LF2D9, LF5C2;
begin
  asm
    je @LB7F2
    jmp LBAA1
    @LB7F2:
  end;
  WriteLn('TEN POKOJ JEST CALY OBRYZGANY KRWIA NA SCIANACH FLAKI I MOZGI LODZKIE ');
  if G005E = 16 then
    WriteLn('OGROMNY POTWOR WIDZAC MIESO RZUCA SIE NA CIEBIE');
  if G005E = 0 then
    WriteLn('PAROJACE WNETRZNOSCI POTWORA SA ROZWLECZONE DOOKOLA');
  repeat
    asm
      cmp word ptr [5Eh], 10h
      je @LB85E
      db 0E9h, 4Fh, 01h
      @LB85E:
    end;
    G01B0 := 40;
    G01B8 := 11;
    G01B6 := 10;
    asm
      db 9Ah, 0A6h, 44h, 9Dh, 12h
      cmp word ptr [1D2h], 0
      je @LB87F
      db 0E9h, 23h, 01h
      @LB87F:
    end;
    G005E := 0;
    G0212 := Random(30);
    WriteLn('WYCIAGASZ ', G0212, ' MONET Z CIALA POTWORA');
    G021A := G021A + G0212;
    if G017E = 0 then begin
      G019E := Random(20);
      if G019E < 10 then begin
        asm
          mov ax, word ptr [1D6h]
          mov word ptr [17Eh], ax
        end;
        WriteLn('WYCIAGASZ STARY ZARDZEWIALY MIECZ Z CIALA POTWORA');
        G0066 := 500;
      end;
    end;
    if G0184 = 0 then begin
      G019E := Random(20);
      if G019E < 10 then begin
        asm
          mov ax, word ptr [1D6h]
          mov word ptr [184h], ax
        end;
        WriteLn('WYCIAGASZ ZWYKLA MALA TARCZA Z CIALA POTWORA');
        G0068 := 300;
      end;
    end;
    if G0186 = 0 then begin
      G019E := Random(20);
      if G019E < 6 then begin
        asm
          mov ax, word ptr [1D6h]
          mov word ptr [186h], ax
        end;
        WriteLn('WYCIAGASZ ZAKRWAWIONE SERCE Z CIALA POTWORA');
        G006A := 50;
      end;
    end;
    asm
      db 0EBh, 0Bh
    end;
    G01D2 := 0;
    G01D6 := 11;
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('DOL-KLATKI PELNE GAJDY');
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'DOL' then
      G01D6 := 11;
  until G01D6 <> 16;
  LBAA1:
  asm
    cmp word ptr [1D6h], 11h
    je @LBAAB
    db 0E9h, 0F7h, 01h
    @LBAAB:
  end;
  WriteLn('JESTES W POKOJU W KTORYM !JEST! !PLAKAT (SMIERDZI TU) ');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('GORA-KLATKI PELNE GAJDY');
      WriteLn('DOL-TELEPORT!!!');
    end;
    if G0564 = 'PATRZ PLAKAT' then begin
      WriteLn('NA PLAKACIE PISZE:');
      WriteLn('SORRY ZE NIE UMYLEM POKOJU ALE NIE MAM NA TO CZASU');
      WriteLn('JEZELI BYLES AKTYWNY TO POWINIENES LICZYC NA NAGRODE');
      WriteLn('SPRAWDZ CZY LEZY TU COS , POTEM MOZESZ ZEJZD DO TELEPORTU ');
      if (G0058 = 0) and (G005A = 0) and (G068C = 0) and (G005C = 0) and (G005E = 0) then begin
        if G0188 = 0 then
          G0188 := 17;
      end;
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'GORA' then
      G01D6 := 11;
    if G0564 = 'DOL' then
      G01D6 := 18;
  until G01D6 <> 17;
  if G01D6 = 18 then begin
    WriteLn('BBBBBBBBZBZBZBZBZZZZZZZzzzzzzzzzbbzbBbzbzbzBZZZ');
    WriteLn('===-------......_________.....----------....._______....-------======');
    WriteLn('T***E***L***E***P***O***R***T***O***W***A***L***E***S***** *****S***I***E!');
    WriteLn('==========================================================================');
    G01D6 := 1;
  end;
  asm
    cmp word ptr [1D6h], 14h
    je @LBD29
    db 0E9h, 0E1h, 01h
    @LBD29:
  end;
  WriteLn('JESTES W CENTRUM MIASTA : NA SCIANIE JEST PLAKAT (DUZY RUCH) ');
  asm
    db 9Ah, 22h, 2Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'PATRZ PLAKAT' then
      WriteLn('TO JEST MIASTO : RADZ SOBIE SAM!');
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLODNIE-POKOJ CENTRALNY');
      WriteLn('POLNOC-UL.SKLEPIKOWA');
      WriteLn('WSCHOD-UL.CIEMNA');
      WriteLn('ZACHOD-UL.DLUGA');
    end;
    if G0564 = 'WYJSC0IE' then goto LF5C2;
    if G0564 = 'POLODNIE' then
      G01D6 := 1;
    if G0564 = 'POLNOC' then
      G01D6 := 21;
    if G0564 = 'ZACHOD' then
      G01D6 := 30;
    if G0564 = 'WSCHOD' then
      G01D6 := 75;
    TPD_CODE_PREFIX_02;
  until G01D6 <> 20;
  if G01D6 = 75 then begin
    asm
      db 9Ah, 0Ch, 26h, 5Dh, 0Fh
    end;
  end;
  if G01D6 = 30 then begin
    asm
      db 9Ah, 68h, 20h, 5Dh, 0Fh
    end;
  end;
  asm
    cmp word ptr [1D6h], 4Ch
    je @LBF2C
    jmp LC202
    @LBF2C:
  end;
  WriteLn('JESTES W BARZE POD DWOMA PEDALAMI CHCAC ROZWIKLAC TA DZIWNA NAZWE');
  WriteLn('PYTASZ SIE BARMANA : PRZEPRASZAM DLACZEGO TEN BAR NAZYWA SIE  ');
  WriteLn('"POD DWOMA PEDALAMI"? A ON NA TO -WLASCIWIE TO NIE WIEM');
  WriteLn(' ALE SPYTAM SIE ZONY:MAREEEK!!.......(teraz ju'#190' wiesz) ');
  if G0684 = 76 then
    WriteLn('MACIEK , TUTEJSZY BARMAN SERWUJE TUTAJ DRINKI (MOZLIWA LISTA!');
  if G0680 = 76 then
    WriteLn(' PEDAL CZEKA TU NA TEGO JEDYNEGO');
  if G0682 = 76 then
    WriteLn('PARA-JACEK I JUREK OBMYSLAJA MIESIAC MIODOWY');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLODNIE-ULICA CIEMNA');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'POLODNIE' then
      G01D6 := 75;
    if G0564 = 'LISTA' then begin
      WriteLn('DRINK        CENA');
      WriteLn('ORAL DRINK     130');
      WriteLn('ONANISOFT      180');
      WriteLn('PEDAL&SPRZEGLO 220');
    end;
    if G0564 = 'ZABIJ PEDAL' then begin
      asm
        db 9Ah, 00h, 14h, 9Dh, 12h
      end;
      G0680 := 0;
      asm
        db 9Ah, 9Eh, 2Eh, 9Dh, 12h
      end;
    end;
    if G0564 = 'ZABIJ PARA' then begin
      asm
        db 9Ah, 46h, 16h, 9Dh, 12h
      end;
      G0682 := 0;
      asm
        db 9Ah, 46h, 16h, 9Dh, 12h
      end;
    end;
    if G0564 = 'ZABIJ MACIEK' then begin
      asm
        db 9Ah, 00h, 14h, 9Dh, 12h
      end;
      G0684 := 0;
    end;
    if G0564 = 'MAM 18 LAT' then
      WriteLn('I CO Z TEGO ??? A JA MAM 100 LAT I ZYJE !!!');
  until G01D6 <> 76;
  LC202:
  asm
    cmp word ptr [1D6h], 4Dh
    je @LC20C
    jmp LC3E3
    @LC20C:
  end;
  WriteLn('ZNALAZLES SIE WSROD BLUSZCZU , WOKOLO CIEBIE TAJEMNICZE ROSLINY ');
  WriteLn('MUSISZ BARDZO UWAZAC,TU NAWET STOKROTKA MOZE BYC ZABOJCZA');
  asm
    db 9Ah, 59h, 0Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
      db 9Ah, 0E7h, 8Bh, 9Dh, 12h
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLNOC-UL.CIEMNA');
      WriteLn('WSCHOD-BLUSZCZ');
      WriteLn('ZACHOD-BLUSZCZ');
      WriteLn('POLODNIE-BLUSZCZ');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'POLNOC' then
      G01D6 := 75;
    if G0564 = 'WSCHOD' then
      G01D6 := 78;
    if G0564 = 'ZACHOD' then
      G01D6 := 79;
    if G0564 = 'POLODNIE' then
      G01D6 := 80;
  until G01D6 <> 77;
  LC3E3:
  asm
    cmp word ptr [1D6h], 4Eh
    je @LC3ED
    jmp LC528
    @LC3ED:
  end;
  WriteLn('WSZEDLES W GASZCZ ROSLIN I KWIATOW');
  WriteLn('NIE MA CO OPISYWAC WYSTARCZY POWIEDZIEC ZE JEST TU BYDLO CHWASTOW');
  asm
    db 9Ah, 59h, 0Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
      db 9Ah, 0E7h, 8Bh, 9Dh, 12h
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('ZACHOD-BLUSZCZ');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'ZACHOD' then
      G01D6 := 77;
  until G01D6 <> 78;
  LC528:
  asm
    cmp word ptr [1D6h], 4Fh
    je @LC532
    jmp LC66D
    @LC532:
  end;
  WriteLn('SLYSZYSZ POKRZYWE KTORA POZERA BEZBRONNY SZCZAW .... OHYDA');
  WriteLn('WOKOLO TAK CIEMNO,ZE GDYBY NIE JA JUZ DAWNO BYS ZGINA');
  asm
    db 9Ah, 59h, 0Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
      db 9Ah, 0E7h, 8Bh, 9Dh, 12h
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('WSCHOD-BLUSZCZ');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'WSCHOD' then
      G01D6 := 77;
  until G01D6 <> 79;
  LC66D:
  asm
    cmp word ptr [1D6h], 50h
    je @LC677
    jmp LC982
    @LC677:
  end;
  WriteLn('CHOC TO MALO PRAWDOPODOBNE TUTAJ JEST JESZCZE CIEMNIEJ');
  WriteLn('PONADTO W NIEKTORYCH MIEJSCACH ZNAJDUJE SIE BLOTO I INNE BZDURY');
  WriteLn('NA SRODKU ZNAJDUJE SIE STUDNIA I MALO CZYTELNY NAPIS');
  asm
    db 9Ah, 59h, 0Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
      db 9Ah, 0E7h, 8Bh, 9Dh, 12h
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLNOC-BLUSZCZ');
      WriteLn('WSCHOD-BLUSZCZ');
      WriteLn('ZACHOD-BLUSZCZ');
      WriteLn('POLODNIE-BLUSZCZ');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'POLNOC' then
      G01D6 := 77;
    if G0564 = 'ZACHOD' then
      G01D6 := 81;
    if G0564 = 'WSCHOD' then
      G01D6 := 82;
    if G0564 = 'POLODNIE' then
      G01D6 := 83;
    if G0564 = 'PATRZ NAPIS' then
      WriteLn('PISZE TUTAJ : '#2'A'#2'RZY'#2' D'#2' S'#2'UDN'#2' (MOWILEM ZE MALO CZYTELNY)');
    if G0564 = 'PATRZ STUDNIA' then begin
      G019E := Random(3) + 1;
      WriteLn('ZAGLADASZ DO SRODKA STUDNI,COS TAM JEST,WYCI'#164'GASZ ', G019E, ' MONET!');
      G021A := G021A + G019E;
      G019E := Random(100);
      if G019E < 10 then begin
        WriteLn('JAK SMIESZ PODBIERAC MOJE SWIETOSCI , GIN CHAMIE , GIN');
        G019C := G019C - 40;
        WriteLn('ODDAWAJ MOJE PIENIADZE !!!');
        G021A := G021A - 100;
        asm
          cmp word ptr [21Ch], 0
          jl @LC970
          db 7Fh, 0Fh
          cmp word ptr [21Ah], 0
          db 73h, 08h
          @LC970:
        end;
        G021A := 0;
      end;
    end;
  until G01D6 <> 80;
  LC982:
  asm
    cmp word ptr [1D6h], 51h
    je @LC98C
    jmp LCAC7
    @LC98C:
  end;
  WriteLn('PRZEDZIERASZ SIE PRZEZ CALY TEN SYF I NAJCHETNIEJ BYS');
  WriteLn('TERAZ PORZYCZY'#157' KOSIARKI OD SWEGO KOLEGI TOMKA');
  asm
    db 9Ah, 59h, 0Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
      db 9Ah, 0E7h, 8Bh, 9Dh, 12h
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('WSCHOD-BLUSZCZ');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'WSCHOD' then
      G01D6 := 80;
  until G01D6 <> 81;
  LCAC7:
  asm
    cmp word ptr [1D6h], 52h
    je @LCAD1
    db 0E9h, 3Bh, 01h
    @LCAD1:
  end;
  WriteLn('W TEJ KOMNACIE JEST ZNACZNIE JASNIEJ A TO DLATEGO ZE NAPROMIENIOWANE');
  WriteLn('I ZMUTOWANE ROSLINY ID'#164' W TWYM KIERUNKU');
  asm
    db 9Ah, 59h, 0Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
      db 9Ah, 0E7h, 8Bh, 9Dh, 12h
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('ZACHOD-BLUSZCZ');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'ZACHOD' then
      G01D6 := 80;
  until G01D6 <> 82;
  if G01D6 = 83 then begin
    asm
      db 9Ah, 0FAh, 28h, 5Dh, 0Fh
    end;
  end;
  asm
    cmp word ptr [1D6h], 54h
    je @LCC22
    jmp LCDFB
    @LCC22:
  end;
  WriteLn('TO CIEKAWE ZE WCZESNIEJ NIE ZAUWAZYLES TYCH KRARZAKOW PRZEDZIERASZ');
  WriteLn('SIE PRZEZ ICH GASZCZ WYGLADA TO NA NIEZBYT MILA KRAINE');
  WriteLn('DALES NA ZACHOD WIDZISZ JAKIES PODEJRZANE BUDOWLE , A NA POLODNIE BRRRR.');
  WriteLn('NA POLODNIE JAK GDYBY KTOS SIE OBZERAL , ALE BARDZO GLOSNO I NIEBEZPIECZNIE');
  asm
    db 9Ah, 59h, 0Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
      db 9Ah, 0E7h, 8Bh, 9Dh, 12h
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('WSCHOD-BLUSZCZ');
      WriteLn('ZACHOD-BUDYNEK');
      WriteLn('POLODNIE-WEJSCIE DO GROTY ');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'WSCHOD' then
      G01D6 := 83;
    if G0564 = 'ZACHOD' then
      G01D6 := 85;
    if G0564 = 'POLODNIE' then
      G01D6 := 87;
  until G01D6 <> 84;
  LCDFB:
  asm
    cmp word ptr [1D6h], 57h
    je @LCE05
    jmp LCFC2
    @LCE05:
  end;
  WriteLn('MLASK , MLASK KTOS RZECZYWISCIE SIE OBZERA CZY JESTES 100% PEWNY IZ');
  WriteLn('CHCESZ SIE ZAGLEBIC W TE NIEBADANE CZELUSCIE PIEKIELNE?, MOZE LEPIEJ WROC');
  G019E := Random(100);
  if G019E < 40 then begin
    WriteLn('NO PIEKNIE WLAZLES W JAKIES TOKSYCZNE SUBSTANCJE ,AAA, TO PARZY TRACISZ ', 25 - G0190, '%');
    asm
      mov ax, word ptr [19Ch]
      sub ax, 19h
      add ax, word ptr [190h]
      mov word ptr [19Ch], ax
    end;
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLODNIE-GROTA');
      WriteLn('POLNOC-PODEJRZANE KRZAKI');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'POLNOC' then
      G01D6 := 84;
    if G0564 = 'POLODNIE' then
      G01D6 := 88;
  until G01D6 <> 87;
  LCFC2:
  asm
    cmp word ptr [1D6h], 58h
    je @LCFCC
    jmp LD1FB
    @LCFCC:
  end;
  WriteLn('MOJ BOZE , COZ TO JEST , NA TRONIE SIEDZI 20 RAZY WIEKSZA OD CIEBIE POKRZYWA');
  WriteLn('WOKOL NIEJ UWIJAJA SIE PRACOWITE MLECZE DOSTARCZAJAC JEJ SWIEZEGO ');
  WriteLn('MIESA LUDZKIEGO !!! , UWIELBIA ONA MOZGI KTORE WYSSYSA JAK PYSZNY PUDDING ');
  WriteLn('W PEWNYM MOMECIE ZAUWAZA CIEBIE - WITAJ WEDROWCZE PODOBAM CI SIE? - (TAK,NIE)');
  Write('TAK lub NIE >');
  ReadLn(G0564);
  WriteLn('NO TO GIN!!!');
  repeat
    G01B0 := 200;
    G01B8 := 15;
    G01B6 := 18;
    B024C[18] := 5;
    B024C[19] := 1;
    asm
      db 9Ah, 0A6h, 44h, 9Dh, 12h
    end;
    if G01B0 < 0 then begin
      asm
        db 9Ah, 14h, 30h, 9Dh, 12h
        db 9Ah, 9Eh, 2Eh, 9Dh, 12h
        db 9Ah, 0C1h, 30h, 9Dh, 12h
      end;
      if B024C[22] <> 0 then
        B024C[22] := B024C[22] - 50;
    end;
    if G019C > 0 then begin
      WriteLn('UFFF,TO BYLA PRZYGODA,WOKOL GROMADZILY SIE SETKI MLECZOW - NIE MIALBYS SZANS');
      G01D6 := 87;
    end;
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLODNIE-WEJSCIE DO GROTY');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'POLODNIE' then
      G01D6 := 87;
  until G01D6 <> 88;
  LD1FB:
  asm
    cmp word ptr [1D6h], 55h
    je @LD205
    jmp LD41D
    @LD205:
  end;
  WriteLn('DO DOBRA WYGLADA TO NA JAKIS DOM , WEJDZMY DO SRODKA ');
  WriteLn('GOD DAMN , A NIECH MNIE MA MATEUSZ W SWOJEJ OPIECE , TE DRZWI ZYJA !!!');
  if G0688 <> 0 then
    WriteLn('DRZWI WYCIAGAJA SWE DREWNIANE RECE W TWYM KIERUNKU MOWIAC : NIE WPUSZCZE');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
    end;
    if (G0564 = 'ZABIJ DRZWI') and (G0688 <> 0) then begin
      asm
        db 9Ah, 23h, 15h, 9Dh, 12h
      end;
      if G019C > 0 then
        G0688 := 0;
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('WSCHOD-PODEJRZANE KRZAKI');
      if G0688 <> 0 then
        WriteLn('ZACHOD-GDYBY NIE TE CHOLERNE DRZWI ... ');
      if G0688 = 0 then
        WriteLn('ZACHOD-WEJSCIE DO DOMKU');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'WSCHOD' then
      G01D6 := 84;
    if G0564 = 'ZACHOD' then begin
      if G0688 = 0 then
        G01D6 := 86;
    end;
    if G0564 = 'ZACHOD' then begin
      if G0688 <> 0 then
        WriteLn('SPROBOJ OMINAC TE MEGA-PRZYPAKOWANE DRZWI KTORYCH BY SIE HE-MAN NIE POWSTYDZIL');
    end;
  until G01D6 <> 85;
  LD41D:
  asm
    cmp word ptr [1D6h], 56h
    je @LD427
    jmp LD7F0
    @LD427:
  end;
  WriteLn('DOBRA JESTES W SRODKU BRAK OSWIETLENIA CIE NIE WZRUSZA , DOOKOLA ROZNE GARNKI');
  if G068A <> 0 then
    WriteLn('W ROGU ZAUWAZASZ MALEGO WYGLODZONEGO ELFIEGO STARUCHA');
  if G068A = 0 then
    WriteLn('WIDZISZ TU TYLKO PLASZCZ PO STARUCHU KTORY ZNIKNA W PRZESTRZEN');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    asm
      db 9Ah, 37h, 91h, 9Dh, 12h
    end;
    if G0564 = 'DAWAJ KUNSZT' then
      G01D4 := G01D4 + 500;
    if G0564 = 'PATRZ GARNKI' then
      WriteLn('Z JEZOREM NA WIERZCHU PATRZYSZ DO GARNKOW LECZ NIC W NICH NIE MA');
    if (G0564 = 'ROZMAWIAJ STARUCH') and (G01AA > -30) then begin
      asm
        cmp word ptr [21Ch], 0
        jl @LD55E
        db 7Fh, 63h
        cmp word ptr [21Ah], 0C8h
        db 73h, 5Bh
        @LD55E:
      end;
      if G007A = 0 then begin
        WriteLn('STARUCH MOWI CI : HEJ KTO TY JESTES CZY ZE MAGICZNE DRZWI NIE POWSTRZYMALY CIE?');
        WriteLn('MUSISZ BYC NIEZLYM WOJOWNIKIEM ,SPOXOLANDIA, GLODNY JESTEM PRZYNIES MI 4 WEKI ');
        WriteLn('ORAZ OKOLO 200 KASY , A DAM CI TAKIE NUMERY O JAKICH CI SIE NIE SNILO....');
      end;
    end;
    if G0564 = 'ROZMAWIAJ STARUCH' then begin
      if G01AA < -30 then begin
        asm
          cmp word ptr [21Ch], 0
          jg @LD5EE
          jge @LD5E3
          jmp LD6C0
          @LD5E3:
          cmp word ptr [21Ah], 0C7h
          ja @LD5EE
          jmp LD6C0
          @LD5EE:
        end;
        WriteLn('STARUCH MOWI CI : OOO JAKA PIEKNA WEKA ... MNIAM I DRUGA TRZECIA I CZWARTA');
        WriteLn('TO BYLO DOBRE ZARCIE !!! , DAWAJ KASE , PIENIADZE !!! , CO SIE TAK GAPISZ?');
        WriteLn('WYNOCHA STAD !!! MRAMMMARAMMARAMAAMMARAM BUM !! -T-E-L-E-P-O-R-T-Y');
        WriteLn('WYGLADA ZE ZROBIL CIE W BUCA , A MOZE JEDNAK NIE , CO TO ? , SCROLL POWROTU');
        WriteLn('I PIWSKO NA OSLODZENIE ZYCIA , NO TRUDNO PRZYNAJMNIEJ CZEGOS SIE NAUCZYLES');
        G01D6 := 20;
        G007C := G007C - 10;
        G01AA := G01AA + 40;
        G021A := G021A - 200;
        G007A := G007A - 10;
        G01D4 := G01D4 + 50;
        G0182 := G0182 - 2;
      end;
    end;
    LD6C0:
    if (G0564 = 'ROZMAWIAJ STARUCH') and (G007A < 0) then begin
      WriteLn('AAAA SPADAJ STAD BO CI KOSCI POLAMIE');
      G01D6 := 16;
    end;
    if (G0564 = 'ZABIJ STARUCH') and (G068A <> 0) then begin
      asm
        db 9Ah, 69h, 0Eh, 9Dh, 12h
      end;
      G068A := 0;
      WriteLn('HMMM UBRANIE JEST , ALE CIALO GDZIES ZNIKNELO , WTEM SLYSZYSZ GLOS :');
      WriteLn('--- TO BYL TWOJ BLAD --- , DOSTAJESZ OCMIENIA LECZ NIE WIESZ CO TO BYLO');
      B024C[16] := B024C[16] - 1;
    end;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('WSCHOD-BUDYNEK');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'WSCHOD' then
      G01D6 := 85;
  until G01D6 <> 86;
  LD7F0:
  asm
    cmp word ptr [1D6h], 15h
    je @LD7FA
    jmp LD9CA
    @LD7FA:
  end;
  WriteLn('JESTES NA ULICY NA ULICY SKLEPIKOWEJ - JAK SAMA NAZWA WZKAZUJE  ');
  WriteLn('JEST TU PARE SKLEPIKOW KTORE BYC MOZE CI SIE PRZYDADZA');
  asm
    db 9Ah, 22h, 2Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLODNIE-CENTRUM MIASTA');
      WriteLn('POLNOC-UL.SKLEPIKOWA');
      WriteLn('WSCHOD-PIEKARNIA');
      WriteLn('ZACHOD-ZBROJOWNIA');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'POLODNIE' then
      G01D6 := 20;
    if G0564 = 'POLNOC' then
      G01D6 := 22;
    if G0564 = 'WSCHOD' then
      G01D6 := 23;
    if G0564 = 'ZACHOD' then
      G01D6 := 24;
    TPD_CODE_PREFIX_02;
  until G01D6 <> 21;
  LD9CA:
  asm
    cmp word ptr [1D6h], 16h
    je @LD9D4
    jmp LDBA4
    @LD9D4:
  end;
  WriteLn('CIAGNIE SIE TEDY ULICA SKLEPIKOWA JEST TU JESZCZE PARE  ');
  WriteLn('INTERESUJACYCH SKLEPOW. DALEJ CIAGNIE SIE KILKA ULIC....');
  asm
    db 9Ah, 22h, 2Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLODNIE-UL.SKLEPIKOWA');
      WriteLn('POLNOC-ROZJAZD!');
      WriteLn('WSCHOD-SKLEP WIELOBRANZOWY');
      WriteLn('ZACHOD-SKLEP MAGICZNY  ');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'POLODNIE' then
      G01D6 := 21;
    if G0564 = 'WSCHOD' then
      G01D6 := 25;
    if G0564 = 'ZACHOD' then
      G01D6 := 26;
    if G0564 = 'POLNOC' then
      G01D6 := 100;
    TPD_CODE_PREFIX_02;
  until G01D6 <> 22;
  LDBA4:
  asm
    cmp word ptr [1D6h], 65h
    je @LDBAE
    jmp LDDA8
    @LDBAE:
  end;
  WriteLn('IDZIESZ DROGA , MIASTA PO DRODZE MIJASZ DROGOWSKAZ . JEST TU O WIELE ');
  WriteLn('NIEBEZPIECZNIEJ NIZ W MIESCIE PELNO TU ZEZIMIERZKOW ROZNEGO RODZAJU');
  WriteLn('JESLI NIE CHCESZ MIEC KLOPOTOW LEPIEJ DOBRZE TRYMAJ SIE DROGI....');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('WSCHOD-ROZJAZD!');
      WriteLn('ZACHOD-DROGA');
      WriteLn('POLNOC-LAS');
      WriteLn('POLODNIE-LAS');
    end;
    if G0564 = 'PATRZ DROGOWSKAZ' then
      WriteLn('WSCHOD - MIASTO , ZACHOD - SHIGGHLERATHR');
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'WSCHOD' then
      G01D6 := 100;
    if G0564 = 'ZACHOD' then
      G01D6 := 102;
    if G0564 = 'POLNOC' then
      G01D6 := 104;
  until G01D6 <> 101;
  LDDA8:
  asm
    cmp word ptr [1D6h], 66h
    je @LDDB2
    jmp LDF4C
    @LDDB2:
  end;
  WriteLn('IDZIESZ DALEJ KAMIENISTA DROGA , BRZYDALA BI CI SIE JAKA BRYCZKA NALEPIEJ ');
  WriteLn('MODEL SZKAPA 2000 , ALE COZ KONIE SA TYLKO DLA NAJBOGATSZYCH');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('WSCHOD-DROGA');
      WriteLn('ZACHOD-DROGA');
      WriteLn('POLNOC-LAS');
      WriteLn('POLODNIE-LAS');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'WSCHOD' then
      G01D6 := 101;
    if G0564 = 'ZACHOD' then
      G01D6 := 103;
  until G01D6 <> 102;
  LDF4C:
  asm
    cmp word ptr [1D6h], 67h
    je @LDF56
    db 0E9h, 9Ch, 01h
    @LDF56:
  end;
  WriteLn('CO TO ZA GLUPOTA ? DROGA SKRECA TROCHE W LEWO , TROCHE W PRAWO ALE ');
  WriteLn('PRZECIEZ ROWNIE DOBRZE MOGLA BY ISC SRODKIEM , ZYSKALI BY NA TYM WSZYSCY');
  WriteLn('A SZCZEGOLNIE TY ,  BO BOLA CIE NOGI OD TEGO CHODZENIA NIEMOZEBNIE');
  WriteLn('UPS DROGA SIE KONCZY NA TEJ NIEPRZEPASTNEJ RZECE O DALSZEJ PODROZY NIE MA MOWY');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('WSCHOD-DROGA');
      WriteLn('POLNOC-LAS');
      WriteLn('POLODNIE-LAS');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'WSCHOD' then
      G01D6 := 102;
  until G01D6 <> 103;
  if G01D6 = 100 then begin
    asm
      db 9Ah, 44h, 2Eh, 5Dh, 0Fh
    end;
  end;
  asm
    cmp word ptr [1D6h], 17h
    je @LE108
    jmp LE2A1
    @LE108:
  end;
  WriteLn('JESTES W PIEKARNI , SKLEP PRZESIAKNIETY JEST PRZYJEMNYM ZAPACHEM CHLEBA ');
  WriteLn('PIEKARZ MILO SIE NA CIEBIE PATRZY WYCIERAJAC MAKE Z TWARZY');
  WriteLn('NA SCIANIE  JEST PLAKAT CALY W MACE');
  asm
    db 9Ah, 22h, 2Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'PATRZ PLAKAT' then begin
      WriteLn('LISTA-LISTA DOSTEPNYCH RZECZY,KUP (PRZEDMIOT)-KUPUJESZ GO ');
      WriteLn('PO ODEJSCIU OD LADY REKLAMACJI NIE UWZGLEDNIA SIE');
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('ZACHOD-ULICA SKLEPIKOWA');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'ZACHOD' then
      G01D6 := 21;
    TPD_CODE_PREFIX_06;
  until G01D6 <> 23;
  LE2A1:
  asm
    cmp word ptr [1D6h], 18h
    je @LE2AB
    jmp LE42B
    @LE2AB:
  end;
  WriteLn('JESTES W ZBROJOWNI - SKLEP NIEDAWNO ZOSTAL OTWARTY');
  WriteLn('SPRZEDAWCA(BRZYDKA AURA) STARA SIE WCISNAC CI JAKIS TOWAR ');
  WriteLn('NA SCIANIE WISI PLAKAT');
  asm
    db 9Ah, 22h, 2Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    TPD_CODE_PREFIX_07;
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('WSCHOD-ULICA SKLEPIKOWA');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'WSCHOD' then
      G01D6 := 21;
    if G0564 = 'PATRZ PLAKAT' then
      WriteLn('LISTA,KUP XXX I SPRZEDAJ XXX TO JEST DOSTEPNE W TYM SKLEPIE ');
    TPD_CODE_PREFIX_02;
  until G01D6 <> 24;
  LE42B:
  asm
    cmp word ptr [1D6h], 19h
    je @LE435
    jmp LE599
    @LE435:
  end;
  WriteLn('WSZEDLES DO SKLEPU WIELOBRANZOWEGO,STWIERDZASZ OBECNOSC SPRZEDAWCY');
  WriteLn('NA DRZWIACH ZOSTALA WYWIESZONA WYWIESZKA');
  asm
    db 9Ah, 22h, 2Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('ZACHOD-ULICA SKLEPIKOWA');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'ZACHOD' then
      G01D6 := 22;
    if G0564 = 'PATRZ WYWIESZKA' then
      WriteLn('* SKLEP OTWARTY DO ODWOLANIA *');
    TPD_CODE_PREFIX_02;
    TPD_CODE_PREFIX_08;
  until G01D6 <> 25;
  LE599:
  asm
    cmp word ptr [1D6h], 1Ah
    je @LE5A3
    jmp LE6EB
    @LE5A3:
  end;
  WriteLn('WCHODZISZ DO SKLEPU ALE NICZEGO TU NIE MA POZA SPRZEDAWCA I JEGO TOWAREM');
  asm
    db 9Ah, 22h, 2Ch, 9Dh, 12h
  end;
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('WSCHOD-ULICA SKLEPIKOWA');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'WSCHOD' then
      G01D6 := 22;
    if G0564 = 'PATRZ PLAKAT' then
      WriteLn('* OTWARTE Z POWODU CHOROBY *');
    TPD_CODE_PREFIX_09;
    TPD_CODE_PREFIX_02;
  until G01D6 <> 26;
  LE6EB:
  asm
    cmp word ptr [1D6h], 1Fh
    je @LE6F5
    db 0E9h, 5Fh, 01h
    @LE6F5:
  end;
  WriteLn('IDAC ULICA DLUGA NA POLNOC SPOSTRZEGASZ DOLINE ROZRYWEK');
  WriteLn('A NA POLODNIE BASNIOWY GAJ...........');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('WSCHOD-ULICA DLUGA');
      WriteLn('POLNOC-DOLINA ROZRYWEK');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'WSCHOD' then
      G01D6 := 30;
    if G0564 = 'POLNOC' then
      G01D6 := 60;
  until G01D6 <> 31;
  if G01D6 = 60 then begin
    asm
      db 9Ah, 2Eh, 23h, 5Dh, 0Fh
    end;
  end;
  TPD_CODE_PREFIX_10;
  asm
    cmp word ptr [1D6h], 20h
    je @LE86D
    db 0E9h, 0A8h, 01h
    @LE86D:
  end;
  WriteLn('CZESC TO ARENA PRZYCHODZA TU TACY JAK TY PO TO ABY MORDOWAC');
  WriteLn('!!!!!O NIE!!!!!!!! TO STRASZNE!!! ( SIE DAL NABRAC ) (NAPISZ PATRZ PLAKAT');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'MODE' then begin
      asm
        db 9Ah, 14h, 31h, 9Dh, 12h
      end;
    end;
    if G0564 = 'PATRZ PLAKAT' then begin
      WriteLn('NA PLAKACIE PISZE');
      WriteLn('NIE ATAKUJ LUDZI I ZWIERZAT Z ZOO CHYBA ZE MASZ 3 LEVEL( LUB WYZEJ :P)');
    end;
    if G0564 = 'EXIT' then begin
      WriteLn('DOSTEPNE WYJSCIA:');
      WriteLn('POLODNIE-ULICA DLUGA');
      WriteLn('POLNOC-ARENA');
    end;
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'POLODNIE' then
      G01D6 := 30;
    if G0564 = 'POLNOC' then
      G01D6 := 33;
  until G01D6 <> 32;
  asm
    db 9Ah, 60h, 71h, 9Dh, 12h
  end;
  if G01D6 = 10000 then
    TPD_CODE_PREFIX_05;
  if G019C > G0664 then begin
    asm
      mov ax, word ptr [664h]
      mov word ptr [19Ch], ax
    end;
  end;
  asm
    cmp word ptr [1D6h], 3E8h
    je @LEA3F
    db 0E9h, 73h, 0Bh
    @LEA3F:
  end;
  if G017E = G0180 then
    WriteLn('W TWYM POKOJU LEZY !STARY! ZARDZEWIALY MIECZ');
  if G0184 = G0180 then
    WriteLn('W TYM POKOJU ZNAJDUJE SIE !MALA! TARCZA');
  if G0186 = G0180 then
    WriteLn('W TYM POKOJU ZNAJDUJE SIE ZAKRWAWIONE !SERCE!');
  if G0188 = G0180 then
    WriteLn('W TYM POKOJU ZNAJDUJE SIE !DYPLOM! MUD SZKOLY');
  if G018A = G0180 then
    WriteLn('TU LEZY !FAJKA!');
  repeat
    Write(G019C, '%.', G01D4, '>');
    ReadLn(G0564);
    if G0564 = 'PAMIETAJ' then
      TPD_CODE_PREFIX_04;
    if G0564 = 'SCAN' then
      WriteLn('FUNKCJA BEDZIE DOSTEPNA ZA DWA LATA , I TAK ZGINIESZ , I TAK :) ');
    if G0564 = 'CZYSC EKRAN' then begin
      asm
        db 9Ah, 0CCh, 01h, 0Fh, 1Ch
      end;
    end;
    if G0564 = 'DAWAJ EN' then
      G019C := G019C + 200;
    if G0564 = 'ZABIERAJ KASE' then
      G021A := G021A - 100;
    if G0564 = 'USTAW SZ' then begin
      G01C4 := 0;
      G01C2 := 0;
      G0224 := 0;
    end;
    if G0564 = 'ZDEJMUJ' then begin
      G0218 := 0;
      G0054 := 0;
      G0060 := 0;
      asm
        mov byte ptr [264h], 0
      end;
      G017E := -10;
      G0184 := -10;
      G018E := G018E - 1;
    end;
    if G0564 = 'EXIT' then
      WriteLn('NAPISZ UNMODE ');
    if G0564 = 'WYJSCIE' then goto LF5C2;
    if G0564 = 'JA' then
      TPD_CODE_PREFIX_00;
    asm
      db 9Ah, 36h, 5Ah, 9Dh, 12h
    end;
    if G0056 = 1 then begin
      G0564 := 'ZDOLNOSCI';
      G0056 := 0;
      WriteLn(G0180, ' MIECHO!');
    end;
    if (G0564 = 'UZYJ PIWO') and (G007C <= -10) then begin
      G007C := G007C + 10;
      WriteLn('GDY POCZULES AMBROZJE W USTACH ODZYSKALES 10 MANY ZAS GDY GO WYPILES 10% E.');
      G0182 := G0182 - 1;
      G019C := G019C + 10;
      G01AC := G01AC + 10;
    end;
    if (G0564 = 'UZYJ STARY') and (G017E = -10) and (G0054 = 0) then begin
      G017E := -100;
      G0054 := 1;
      WriteLn('UZYWASZ STAREGO ZARDZEWIALEGO MIECZA JAKO BRONI');
      G018E := G018E + 1;
      G0224 := G0224 + 3;
    end;
    if (G0564 = 'ODLOZ STARY') and (G017E = -100) and (G0054 = 1) then begin
      G017E := -10;
      G0054 := 0;
      WriteLn('CHOWASZ STARY ZARDZEWIALY MIECZ I NIE UZYWASZ GO JAKO BRONI');
      G018E := G018E - 1;
      G0224 := G0224 - 3;
    end;
    if (G0564 = 'UZYJ MALA') and (G0060 = 0) and (G0184 = -10) then begin
      G0060 := 1;
      G01C2 := G01C2 + 15;
      G01C4 := G01C4 + 1;
      G0184 := -100;
      WriteLn('UZYWASZ MALEJ TARCZY JAKO TARCZY');
    end;
    if (G0564 = 'ODLOZ MALA') and (G0060 = 1) and (G0184 = -100) then begin
      G0060 := 0;
      G01C2 := G01C2 - 15;
      G01C4 := G01C4 - 1;
      G0184 := -10;
      WriteLn('JUZ NIE UZYWASZ MALEJ TARCZY JAKO TARCZY');
    end;
    asm
      db 9Ah, 0C5h, 64h, 9Dh, 12h
    end;
    if (G0564 = 'ZWIEJ') and (G01CE > 0) then begin
      WriteLn('PONIZEJ ILU ENERGII CHCESZ UCIEKAC?');
      ReadLn(G01D0);
    end;
    if G0564 = 'SPIJ' then begin
      G0070 := 0;
      G0070 := G0070 + 1;
      asm
        mov ax, 1388h
        push ax
        db 9Ah, 0A8h, 02h, 0Fh, 1Ch
      end;
      WriteLn('SPISZ JUZ ', G0070, ' GODZIN');
      G01D4 := G01D4 - 20;
      G019C := G019C + 10;
      asm
        db 9Ah, 08h, 03h, 0Fh, 1Ch
        or al, al
        db 74h, 9Eh
      end;
      WriteLn('PO OBUDZENIU STWIERDZILES ZE ZYSKALES ', (10 * G0070) div 1, ' ENERGI I STRACILES ',
      20 * G0070 - Random(G0070 * 2), ' KUNSZTU');
      G01D4 := G01D4 + Random(G0070 * 2);
      if G0070 > 4 then begin
        WriteLn('DLUGI SEN DODATKOWO POZWOLIL CI ODPOCZAC : ZYSKALES ', G018C, 'ENERGI');
        G019C := G019C + G018C;
      end;
      if G0070 > 8 then begin
        WriteLn('PELNOWARTOSCIOWY SEN SPOWODOWAL SUPER ZYSK : ', G018C * 2, 'ENERGI');
        asm
          mov ax, word ptr [18Ch]
          shl ax, 1
          add ax, word ptr [19Ch]
          mov word ptr [19Ch], ax
        end;
      end;
      if G019C > G0664 then begin
        asm
          mov ax, word ptr [664h]
          mov word ptr [19Ch], ax
        end;
      end;
    end;
    if (G0564 = 'POROWNAJ') and (B024C[17] > 0) then begin
      G019E := Random(100);
      asm
        mov al, byte ptr [25Dh]
        cbw
        cmp ax, word ptr [19Eh]
        db 7Eh, 10h
        db 9Ah, 46h, 1Fh, 9Dh, 12h
      end;
      G01AC := G01AC - 10;
      asm
        db 0EBh, 25h
      end;
      WriteLn('POPELNILES PEWNE BLEDY I NIE UDALO SIE WYKONAC CZARU');
      G01AC := G01AC - 5;
    end;
    if G0564 = 'DAWAJ KASE' then
      G021A := G021A + 5000;
    if (G0564 = 'ODRZUC PACZEK') or (G0564 = 'ODRZUC CIASTKO') or (G0564 = 'ODRZUC SUCHA RACJA') or
    (G0564 = 'ODRZUC BULKA') or (G0564 = 'ODRZUC CHLEB') or (G0564 = 'ODRZUC WEKA') or
    (G0564 = 'ODRZUC SERCE') or (G0564 = 'ODRZUC BIGOS') then begin
      WriteLn('JAK SMIESZ WYRZUCAC JEDZENIE!!! WSTYD MI ZA CIEBIE !!! NIE POZWOLE !!!');
    end;
    asm
      mov di, 564h
      push ds
      push di
      mov di, 0AEFCh
      push cs
      push di
      db 9Ah, 0D7h, 09h, 71h, 1Ch
      jne @LF1D6
      cmp word ptr [78h], 0
      db 7Fh, 1Eh
      @LF1D6:
    end;
    if G0564 = 'UZYJ SCROLL POWROT' then begin
      if G007A < 0 then begin
        G019E := Random(100);
        if G0564 = 'UZYJ SCROLL POWROT' then begin
          G019E := Random(1);
          G007A := G007A + 10;
          G0182 := G0182 - 1;
        end;
        if G019E <= G0078 then begin
          WriteLn('OTWIERASZ MAGICZNY PORTAL KTORY PRZENOSI CIE DO MIASTA');
          G01AC := G01AC - 15;
          G0180 := 20;
        end;
        if G019E > G0078 then begin
          asm
            mov ax, word ptr [78h]
            add ax, 1Eh
            cmp ax, word ptr [19Eh]
            jle LF29B
          end;
          WriteLn('NIE UDAJE CI SIE OTWORZYC MAGICZNEGO PORTALU');
          G01AC := G01AC - 5;
        end;
        LF29B:
        asm
          mov ax, word ptr [78h]
          add ax, 1Dh
          cmp ax, word ptr [19Eh]
          jge LF2D9
        end;
        WriteLn('OTWIERASZ MAGICZNY PORTAL KTORY JEDNAK PRZENOSI CIE DO INNEGO MIEJSCA');
        G01AC := G01AC - 10;
        G0180 := Random(100) + 1;
      end;
    end;
    LF2D9:
    if (G0564 = 'UZYJ SCROLL POROWNYWANIE') and (G0230 < 0) then begin
      asm
        db 9Ah, 46h, 1Fh, 9Dh, 12h
      end;
      G01AC := G01AC - 10;
      G0230 := G0230 + 10;
      G0182 := G0182 - 1;
    end;
    if G0564 = 'KOP' then begin
      if G01C8 > 0 then begin
        WriteLn('ZADAM CI PARE PYTAN:');
        WriteLn('1)PONIZEJ JAKIEJ ENERGI CHCESZ ZACZAC KOPAC');
        ReadLn(G01CC);
        WriteLn('2)DO JAKIECH ILOSCI MANA CHCESZ KOPAC');
        ReadLn(G01CA);
      end;
    end;
    if G0564 = 'JESTEM SPEEDE' then
      G021E := G021E - 10;
    if G0564 = 'ZDOLNOSCI' then begin
      if G018C > 10 then begin
        if G018E > 11 then
          WriteLn('KOPANIE       - ', G01C8, '%');
      end;
      if G018C > 10 then begin
        if G0190 > 10 then
          WriteLn('UCIEKANIE     - ', G01CE, '%');
      end;
      if G018C > 15 then begin
        if G0190 > 11 then
          WriteLn('PAROWANIE     - ', G01C6, '%');
      end;
      if G018C > 11 then
        WriteLn('POROWNYWANIE  - ', B024C[17], '%');
      if G018C > 18 then
        WriteLn('POTRAWKI      - ', G0074, '%');
      if G018C > 19 then
        WriteLn('POWROT        - ', G0078, '%');
    end;
    asm
      db 9Ah, 21h, 6Eh, 9Dh, 12h
    end;
    if G0564 = 'WLACZ POSTAC' then
      TPD_CODE_PREFIX_11;
    if (G0564 = 'UNMODE') or (G0564 = 'UM') then begin
      asm
        mov ax, word ptr [180h]
        mov word ptr [1D6h], ax
      end;
    end;
  until G01D6 <> 1000;
  G01D2 := 0;
  asm
    cmp word ptr [1D6h], 0C1h
    je LF5C2
    db 0E9h, 2Eh, 0BBh
  end;
  LF5C2:
end;
{$S+}
begin
  TPD_CODE_PREFIX_03;
  TPD_CODE_PREFIX_0A;
  TPD_CODE_PREFIX_13;
  _C0;
  _C1;
end.
