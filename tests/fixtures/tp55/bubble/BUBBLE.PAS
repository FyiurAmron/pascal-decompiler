program Bubble;
uses Crt, Graph, Anmsprt;
type
  TLowScoreTable = record
    Names: array[1..8] of string[12];
    Scores: array[1..8] of Integer;
  end;
  TBubbleBoard = array[1..8,1..8] of Integer;
var
  ScreenScale, GameResult: Integer;
  GraphicsDriver, GraphicsMode: Integer;
  PlayerCount, InfoPage, SettledCount, GlueOption: Integer;
  PreviousBubble, CursorX: Integer;
  UnusedWord: Integer;
  DropColumn, CurrentBubble: Integer;
  Player1Points, Player2Points, SpeedOption: Integer;
  Player1BubbleCount, Player2BubbleCount, SearchScratch: Integer;
  DriverPath: string;
  IntroY, IntroX: array[1..6] of Integer;
  IntroSettled: array[1..6] of Boolean;
  IntroVelocity: array[1..6] of Real;
  Board, UnusedBoard, SavedBoard, TrialBoard: TBubbleBoard;
  Player2Queue, Player1Queue: array[1..6] of Integer;
  LowScores: TLowScoreTable;
  GameOver, Player1Turn, AllSameType: Boolean;
  LowScoreFile: file of TLowScoreTable;

procedure PrepareIntroAndLoadScores;
var
  I: Integer;
begin
  for I := 1 to 6 do begin
    IntroY[I] := 100 - I * 16;
    IntroX[I] := I * 40 + 160;
    IntroVelocity[I] := 0.4;
    IntroSettled[I] := False;
  end;
  SettledCount := 0;
  for I := 1 to 7 do Sprite(I + 6, I * 40 + 140, 192);
  Assign(LowScoreFile, 'Hs.dat');
  {$I-} Reset(LowScoreFile); {$I+}
  if IOResult = 0 then Read(LowScoreFile, LowScores)
  else begin
    for I := 1 to 8 do LowScores.Scores[I] := I * 30;
    LowScores.Names[1] := 'Hello To';
    LowScores.Names[2] := 'Mum!';
    LowScores.Names[3] := 'Paul';
    LowScores.Names[4] := 'Nikki';
    LowScores.Names[5] := 'Chris';
    LowScores.Names[6] := 'GAD';
    LowScores.Names[7] := 'Kenneth';
    LowScores.Names[8] := 'Jim';
  end;
end;

procedure AnimateIntroAndReadOptions;
var
  I, OldY, X, NewY: Integer;
begin
  PrepareIntroAndLoadScores;
  SetFillStyle(SolidFill, Black);
  repeat
    for I := 1 to 6 do
      if not IntroSettled[I] then
      begin
        if (IntroY[I] > 150) and (IntroVelocity[I] >= 0.5) then
        begin
          IntroVelocity[I] := -(IntroVelocity[I] - 0.7);
          Sprite(14, IntroX[I], IntroY[I]);
          Sound(1500);
          Delay(30);
          NoSound
        end
        else
          IntroVelocity[I] := IntroVelocity[I] + 0.3;
        OldY := IntroY[I];
        IntroY[I] := IntroY[I] + Trunc(IntroVelocity[I]);
        NewY := IntroY[I];
        X := IntroX[I];
        if IntroVelocity[I] > 0 then
          SpriteBar(I, X, NewY, X, OldY - 1, X + 32, NewY - ScreenScale)
        else
          SpriteBar(I, X, NewY, X, NewY + 32, X + 32, OldY + 33 - ScreenScale);
        if (IntroVelocity[I] < 0.5) and (IntroVelocity[I] > 0) and (150 - ScreenScale < IntroY[I]) then
        begin
          IntroSettled[I] := True;
          SettledCount := SettledCount + 1
        end
      end
  until (SettledCount = 6) or KeyPressed;
  Shadow(200, 250, 2, 10, '         Version 1.0');
  Shadow(200, 266, 2, 10, '(C) F.Dodd & J.Warburton 1990');
  Shadow(230, 283, 2, 10, 'How many players (1-2)');
  PlayerCount := 0;
  repeat
    case ReadKey of
      '1': PlayerCount := 1;
      '2': PlayerCount := 2
    else
    end
  until PlayerCount > 0;
  GlueOption := 0;
  Shadow(230, 298, 2, 10, 'Bubble glue ON? (Y/N)');
  repeat
    case ReadKey of
      'y', 'Y': GlueOption := 1;
      'n', 'N': GlueOption := 2
    else
    end
  until GlueOption > 0;
  SpeedOption := 0;
  Shadow(222, 314, 2, 10, 'Slow or Fast game? (S/F)');
  repeat
    case ReadKey of
      's', 'S': SpeedOption := 1;
      'f', 'F': SpeedOption := 2
    else
    end
  until SpeedOption > 0
end;

procedure InitializeGraphics;
var
  Reserved: array[1..4] of Byte;
  VGAFile: Text;
begin
  Assign(VGAFile, 'vga');
  {$I-}
  Reset(VGAFile);
  {$I+}
  if IOResult > 0 then
  begin
    GraphicsDriver := CGA;
    GraphicsMode := CGAHi
  end
  else
  begin
    GraphicsDriver := Detect;
    GraphicsMode := VGAHi;
    Close(VGAFile)
  end;
  DriverPath := '';
  InitGraph(GraphicsDriver, GraphicsMode, DriverPath);
  if GetMaxY > 200 then
    ScreenScale := 1
  else
    ScreenScale := 2;
  SetScale(ScreenScale);
  SetViewPort(0, 0, GetMaxX, GetMaxY, True)
end;


procedure ShowIntro;
begin
  LoadSprites('sprites\bubint');
  AnimateIntroAndReadOptions;
  FreeLast
end;

procedure UpdateScoreboard;
var
  I, J: Integer;
  Number: string;
begin
  SetFillStyle(SolidFill, Black);
  Str(Player1BubbleCount, Number);
  SetColor(LightBlue);
  ScaledBar(98, 4, 154, 10 + 3 * ScreenScale);
  ScaledText(98, 4, Number);
  SetColor(LightRed);
  Str(Player2BubbleCount, Number);
  ScaledBar(548, 4, 604, 10 + 3 * ScreenScale);
  ScaledText(548, 4, Number);

  if Player1Points > 5000 then Player1Points := 5000;
  if Player2Points > 5000 then Player2Points := 5000;
  if Player2Points > 0 then
  begin
    ScaledBar(187 + Player2Points div 50, 4, 286, 10);
    SetColor(LightBlue);
    ScaledLine(186, 5, 186 + Player2Points div 50, 5);
    ScaledLine(186, 8, 186 + Player2Points div 50, 8);
    ScaledLine(186, 9, 186 + Player2Points div 50, 9);
    SetColor(Cyan);
    ScaledLine(186, 6, 186 + Player2Points div 50, 6);
    SetColor(LightCyan);
    ScaledLine(186, 7, 186 + Player2Points div 50, 7);
    SetColor(Blue);
    ScaledLine(186, 10, 186 + Player2Points div 50, 10);
    ScaledLine(186, 4, 186 + Player2Points div 50, 4)
  end;
  if Player1Points > 0 then
  begin
    ScaledBar(359 + Player1Points div 50, 4, 458, 10);
    SetColor(LightRed);
    ScaledLine(358, 4, 358 + Player1Points div 50, 4);
    ScaledLine(358, 8, 358 + Player1Points div 50, 8);
    ScaledLine(358, 9, 358 + Player1Points div 50, 9);
    SetColor(LightGray);
    ScaledLine(358, 5, 358 + Player1Points div 50, 5);
    ScaledLine(358, 7, 358 + Player1Points div 50, 7);
    SetColor(White);
    ScaledLine(358, 6, 358 + Player1Points div 50, 6);
    SetColor(Red);
    ScaledLine(358, 10, 358 + Player1Points div 50, 10)
  end;
  if Player1Points >= 5000 then
  begin
    GameOver := True;
    GameResult := 1
  end;
  if Player2Points >= 5000 then
  begin
    GameOver := True;
    if GameResult < 1 then GameResult := 2 else GameResult := 3
  end
end;

procedure DrawPlayfield;
var
  I, J, LastRow: Integer;
  Reserved: array[1..256] of Byte;
begin
  ClearDevice;
  case ScreenScale of
    1: LastRow := 13;
    2: LastRow := 11;
  end;
  for I := 0 to 20 do
    for J := 4 to LastRow do
      Sprite(I mod 12 + 1, I * 32, J * 32 + 4);
  ScaledBar(160, 96, 480, ScreenScale * 2 + 382);
  ScaledBar(0, 32, 640, 96);
  SetColor(7);
  ScaledRect(356, 2, 460, 12);
  ScaledRect(184, 2, 288, 12);
  Shadow(184, 16, 1, 9, 'PLAYER ONE');
  Shadow(376, 16, 4, 12, 'PLAYER TWO');
  Shadow(50, 4, 1, 9, 'SCORE');
  Shadow(500, 4, 4, 12, 'SCORE');
  if ScreenScale = 1 then begin
    SetColor(7);
    ScaledLine(0, 35, GetMaxX, 35);
    ScaledLine(0, 37, GetMaxX, 37);
    ScaledLine(0, 38, GetMaxX, 38);
    SetColor(15);
    ScaledLine(0, 36, GetMaxX, 36);
    SetColor(8);
    ScaledLine(0, 39, GetMaxX, 39);
    SetFillStyle(1, 0);
    ScaledBar(92, 394, 548, 434);
    SetColor(15);
    ScaledRect(92, 394, 548, 434);
    for I := 1 to 6 do
      Sprite(I, I * 32 + 64, 400);
    for I := 7 to 13 do
      Sprite(I, I * 32 + 96, 400);
  end else begin
    SetFillStyle(1, 15);
    ScaledBar(0, 38, GetMaxX, 40);
  end;
  for I := 1 to 8 do
    Sprite(I + 14, 160, I * 32 + 64);
  for I := 1 to 8 do
    Sprite(I + 14, 448, I * 32 + 64);
  for I := 0 to 4 do begin
    Sprite(23, I * 32, 96);
    Sprite(23, I * 32 + 480, 96);
  end;
  Sprite(27, 0, 96);
  Sprite(26, 608, 96);
  Sprite(24, 448, 96);
  Sprite(25, 448, 160);
  LoadSprites('sprites\Bubgraph');
  for I := 1 to 8 do
    Sprite(16, I * 32 + 160, 356);
  DropColumn := 5;
end;

function PlayAgain: Boolean;
var
  Answer: Integer;
begin
  Answer := 0;
  ScaledBar(192, 208, 447, 218 + ScreenScale * 3);
  Shadow(196, 210, 2, 10, 'Do you want another game? (Y/N)');
  repeat
    case ReadKey of
      'y', 'Y': Answer := 1;
      'n', 'N': Answer := 2;
    else
    end
  until Answer > 0;
  if Answer = 1 then PlayAgain := True else PlayAgain := False
end;


function AdvanceBubbleQueue: Integer;
var
  Piece, I, J: Integer;
  Unused: string;
begin
  case Random(21) of
    0, 1, 2, 3: Piece := 1;
    4, 5, 6, 7: Piece := 2;
    8, 9, 10, 11: Piece := 3;
    12, 13, 14, 15: Piece := 4;
    16: Piece := 9;
    17: Piece := 10;
    18: Piece := 11;
    19: Piece := 12;
    20: Piece := 13
  end;
  case Player1Turn of
    False: begin
      Player2BubbleCount := Player2BubbleCount + 1;
      for I := 2 to 6 do
        for J := 1 to 16 do
          if Player2Queue[I] > 0 then
            SpriteBar(Player2Queue[I], (6-I)*32 + J*2, 64,
                      (6-I)*32 + J*2 - 2, 64, (6-I)*32 + J*2 - 1, 95);
      for I := 2 to 6 do Player2Queue[I-1] := Player2Queue[I];
      Sprite(21, 160, 352);
      Delay(100);
      for I := 22 to 24 do begin
        Sprite(I, 160, 352);
        Delay(100)
      end;
      Sprite(25, 160, 352);
      Delay(100);
      Sprite(26, 160, 352);
      Sprite(25, 0, 64);
      Delay(100);
      Sprite(Piece, 0, 64)
    end;
    True: begin
      Player1BubbleCount := Player1BubbleCount + 1;
      if Piece < 9 then Piece := Piece + 4;
      for I := 2 to 6 do
        for J := 1 to 16 do
          if Player1Queue[I] > 0 then
            SpriteBar(Player1Queue[I], 608 - (6-I)*32 - J*2, 64,
                      640 - (6-I)*32 - J*2, 64, 640 - (6-I)*32 - J*2 + 1, 95);
      for I := 2 to 6 do Player1Queue[I-1] := Player1Queue[I];
      Sprite(21, 448, 352);
      Delay(100);
      for I := 22 to 24 do begin
        Sprite(I, 448, 352);
        Delay(100)
      end;
      Sprite(25, 448, 352);
      Delay(100);
      Sprite(26, 448, 352);
      Sprite(25, 608, 64);
      Delay(100);
      Sprite(Piece, 608, 64)
    end
  end;
  AdvanceBubbleQueue := Piece
end;


procedure MoveBubbleToBoard;
var
  GoLeft: Boolean;
  Target, Delta, Step: Integer;
begin
  CursorX := 160 + DropColumn * 32;
  case Player1Turn of
    False: begin
      GoLeft := True;
      Target := 160;
      DropColumn := 0
    end;
    True: begin
      GoLeft := False;
      Target := 448;
      DropColumn := 9
    end
  end;
  while CursorX <> Target do begin
    case GoLeft of
      True: CursorX := CursorX - 1;
      False: CursorX := CursorX + 1
    end;
    Sprite(14, CursorX, 32)
  end;
  Sprite(14, CursorX, 32);
  case DropColumn of
    0: Step := 2;
    9: Step := -2
  end;
  Delta := 0;
  while Abs(Delta) < 32 do begin
    Delta := Delta + Step;
    case Step of
      2: SpriteBar(CurrentBubble, DropColumn*32 + Delta + 160, 64,
                   DropColumn*32 + Delta + 158, 64, DropColumn*32 + Delta + 159, 95);
      -2: SpriteBar(CurrentBubble, DropColumn*32 + Delta + 160, 64,
                    DropColumn*32 + Delta + 191, 64, DropColumn*32 + Delta + 192, 95)
    end;
    Sprite(14, DropColumn*32 + Delta + 160, 32)
  end;
  case DropColumn of
    0: DropColumn := 1;
    9: DropColumn := 8
  end
end;


function MatchOwner(A, B: Integer): Integer;
var
  Unused: string;
begin
  MatchOwner := 0;
  if A div 10 = B then MatchOwner := 1
  else if A = B then MatchOwner := 2
end;


function CellMatchValue(I, J: Integer): Integer;
var
  Value: Integer;
begin
  Value := Board[I,J];
  if PreviousBubble <> Value then AllSameType := False;
  CellMatchValue := 0;
  if (Value > 4) and (Value < 9) then CellMatchValue := 10
  else if (Value > 0) and (Value < 9) then CellMatchValue := 1;
  PreviousBubble := Value
end;

procedure RemoveBubble(c, r, m: Integer);
var
  x, unused1, unused2, unused3, target, y, prev, dx, dy, i: Integer;
  speed: Real;
  done: Boolean;
begin
  Board[c,r] := 0;
  if m = 2 then begin
    SetFillStyle(1, 0);
    Sprite(32, c*32+160, (8-r)*32+98-ScreenScale);
    if r < 2 then r := 2;
    for i := r to 8 do
      if Board[c,i] > 0 then begin
        Board[c,i-1] := Board[c,i];
        Board[c,i] := 0;
        x := c*32+160;
        y := (8-i)*32+96;
        speed := 0.1;
        target := y+32;
        done := False;
        repeat
          if (y > target) and (speed >= 0.5) then begin
            speed := -(speed-1.7);
            case Board[c,i-1] of
              1,5,10,11: Sprite(15, x, y);
              2,3,4: Sprite(19, x, y);
              6,7,8: Sprite(20, x, y);
              9,12: Sprite(18, x, y);
            end;
            Sound(1500);
            Delay(30);
            NoSound;
          end else speed := speed+0.7;
          prev := y;
          y := y+Trunc(speed);
          if y > target then begin
            if GlueOption = 1 then speed := 0.1;
            y := target+1;
          end;
          dy := y;
          dx := x;
          if speed > 0 then
            SpriteBar(Board[c,i-1], dx, dy, dx, prev-ScreenScale, dx+32, dy-ScreenScale)
          else
            SpriteBar(Board[c,i-1], dx, dy, dx, dy+34-ScreenScale*2, dx+32, prev+34-ScreenScale*2);
          if (speed < 0.5) and (speed > 0) and (target-1 < y) then done := True;
        until done;
      end;
  end else
    for i := r to 8 do
      if Board[c,i] > 0 then begin
        Board[c,i-1] := Board[c,i];
        Board[c,i] := 0;
      end;
end;

procedure SwapColumnColors(Col, Mode: Integer);
var
  Row, Tile: Integer;
begin
  for Row := 1 to 8 do begin
    Tile := Board[Col, Row];
    if (Tile < 5) and (Tile > 0) then begin
      Tile := Tile + 4;
      Board[Col, Row] := Tile;
      if Mode = 2 then
        Sprite(Tile, Col * 32 + 160, (8 - Row) * 32 + 98 - ScreenScale);
    end else if (Tile > 0) and (Tile < 9) then begin
      Tile := Tile - 4;
      Board[Col, Row] := Tile;
      if Mode = 2 then
        Sprite(Tile, Col * 32 + 160, (8 - Row) * 32 + 98 - ScreenScale);
    end;
  end;
end;


function ApplySpecialBubble(Tile, Below, Col, Row, Mode: Integer): Boolean;
begin
  ApplySpecialBubble := False;
  if (Below > 4) and (Below < 9) then Below := Below - 4;
  case Tile of
    9: if (Below = 1) or (Below = 2) then ApplySpecialBubble := True;
    10: if Below = 2 then ApplySpecialBubble := True;
    11: if (Below = 2) or (Below = 4) then ApplySpecialBubble := True;
    12: if (Below < 5) and (Below > 0) then ApplySpecialBubble := True;
    13: begin
      SwapColumnColors(Col, Mode);
      RemoveBubble(Col, Row, Mode);
    end;
    else ;
  end;
end;

procedure ResolveSpecialBubbles(Mode: Integer);
var
  Tile, Col, Row, Frequency, Unused, Above: Integer;
begin
  for Col := 8 downto 1 do
    for Row := 8 downto 2 do
    begin
      Tile := Board[Col, Row];
      Above := Board[Col, Row - 1];
      if ApplySpecialBubble(Tile, Above, Col, Row, Mode) then
      begin
        if Mode = 2 then
          for Frequency := 3000 to 3500 do Sound(Frequency);
        NoSound;
        RemoveBubble(Col, Row - 1, Mode)
      end
    end
end;

function BubbleWeight(Tile: Integer): Integer;
begin
  case Tile of
    0: BubbleWeight := 0;
    1, 5: BubbleWeight := 1;
    2, 6: BubbleWeight := 2;
    3, 7: BubbleWeight := 3;
    4, 8: BubbleWeight := 4;
  else
    BubbleWeight := 2
  end
end;


function BubbleStrength(Tile: Integer): Integer;
begin
  case Tile of
    1, 5: BubbleStrength := 8;
    2, 6: BubbleStrength := 12;
    3, 7: BubbleStrength := 16;
    4, 8: BubbleStrength := 32;
  else
    BubbleStrength := 6
  end
end;

procedure CrushOverloadedBubbles(Mode: Integer);
var
  Cell, Column, Row, Weight, Frequency: Integer;
begin
  for Column := 8 downto 1 do begin
    Weight := 0;
    for Row := 8 downto 1 do begin
      Cell := Board[Column, Row];
      Weight := Weight + BubbleWeight(Cell);
      if Weight > BubbleStrength(Cell) then begin
        if Mode = 2 then
          for Frequency := 3000 to 3500 do Sound(Frequency);
        NoSound;
        RemoveBubble(Column, Row, Mode);
      end;
    end;
  end;
end;


function ApplyMatchBonus(N: Integer): Integer;
begin
  if AllSameType = True then ApplyMatchBonus := N * 3
  else ApplyMatchBonus := N;
end;

function EvaluateTrialBoard: Integer;
var
  X, Y, Match, ScoreA, ScoreB, I, J, Cell, PairA, PairB: Integer;
  Stable: Boolean;
  Unused: array[1..512] of Byte;
begin
  ScoreA := 0;
  ScoreB := 0;
  EvaluateTrialBoard := 0;
  repeat
    Stable := True;
    X := 1;
    PairA := 0;
    PairB := 0;
    while (Stable = True) and (X < 9) do begin
      Y := 1;
      while (Stable = True) and (Y < 9) do begin
        if Y < 7 then begin
          AllSameType := True;
          PreviousBubble := Board[X,Y];
          Match := MatchOwner(CellMatchValue(X,Y) + CellMatchValue(X,Y+1) + CellMatchValue(X,Y+2), 3);
          if Match > 0 then begin
            RemoveBubble(X,Y,1);
            RemoveBubble(X,Y,1);
            RemoveBubble(X,Y,1);
            Stable := False;
          end;
          case Match of
            1: ScoreB := ScoreB + ApplyMatchBonus(500);
            2: ScoreA := ScoreA + ApplyMatchBonus(500);
          else ;
          end;
        end;
        if X < 7 then begin
          AllSameType := True;
          PreviousBubble := Board[X,Y];
          Match := MatchOwner(CellMatchValue(X,Y) + CellMatchValue(X+1,Y) + CellMatchValue(X+2,Y), 3);
          if Match > 0 then begin
            RemoveBubble(X,Y,1);
            RemoveBubble(X+1,Y,1);
            RemoveBubble(X+2,Y,1);
            Stable := False;
          end;
          case Match of
            1: ScoreB := ScoreB + ApplyMatchBonus(750);
            2: ScoreA := ScoreA + ApplyMatchBonus(750);
          else ;
          end;
        end;
        if (X < 5) and (Y < 7) then begin
          AllSameType := True;
          PreviousBubble := Board[X,Y];
          Match := MatchOwner(CellMatchValue(X,Y) + CellMatchValue(X+1,Y+1) + CellMatchValue(X+2,Y+2)
                         + CellMatchValue(X+3,Y+1) + CellMatchValue(X+4,Y), 5);
          if Match > 0 then begin
            RemoveBubble(X,Y,1);
            RemoveBubble(X+1,Y+1,1);
            RemoveBubble(X+2,Y+2,1);
            RemoveBubble(X+3,Y+1,1);
            RemoveBubble(X+4,Y,1);
            Stable := False;
          end;
          case Match of
            1: ScoreB := ScoreB + ApplyMatchBonus(2000);
            2: ScoreA := ScoreA + ApplyMatchBonus(2000);
          else ;
          end;
        end;
        if (X < 5) and (Y > 1) then begin
          AllSameType := True;
          PreviousBubble := Board[X,Y];
          Match := MatchOwner(CellMatchValue(X,Y) + CellMatchValue(X+1,Y-1) + CellMatchValue(X+2,Y-2)
                         + CellMatchValue(X+3,Y-1) + CellMatchValue(X+4,Y), 5);
          if Match > 0 then begin
            RemoveBubble(X,Y,1);
            RemoveBubble(X+1,Y-1,1);
            RemoveBubble(X+2,Y-2,1);
            RemoveBubble(X+3,Y-1,1);
            RemoveBubble(X+4,Y,1);
            Stable := False;
          end;
          case Match of
            1: ScoreB := ScoreB + ApplyMatchBonus(2500);
            2: ScoreA := ScoreA + ApplyMatchBonus(2500);
          else ;
          end;
        end;
        if (X < 7) and (Y < 7) then begin
          AllSameType := True;
          PreviousBubble := Board[X,Y];
          Match := MatchOwner(CellMatchValue(X,Y) + CellMatchValue(X+1,Y+1) + CellMatchValue(X+2,Y+2), 3);
          if Match > 0 then begin
            RemoveBubble(X,Y,1);
            RemoveBubble(X+1,Y+1,1);
            RemoveBubble(X+2,Y+2,1);
            Stable := False;
          end;
          case Match of
            1: ScoreB := ScoreB + ApplyMatchBonus(1000);
            2: ScoreA := ScoreA + ApplyMatchBonus(1000);
          else ;
          end;
        end;
        if (X < 7) and (Y > 1) then begin
          AllSameType := True;
          PreviousBubble := Board[X,Y];
          Match := MatchOwner(CellMatchValue(X,Y) + CellMatchValue(X+1,Y-1) + CellMatchValue(X+2,Y-2), 3);
          if Match > 0 then begin
            RemoveBubble(X,Y,1);
            RemoveBubble(X+1,Y-1,1);
            RemoveBubble(X+2,Y-2,1);
            Stable := False;
          end;
          case Match of
            1: ScoreB := ScoreB + ApplyMatchBonus(1000);
            2: ScoreA := ScoreA + ApplyMatchBonus(1000);
          else ;
          end;
        end;
        if X < 7 then begin
          Match := MatchOwner(CellMatchValue(X,Y) + CellMatchValue(X+1,Y), 2);
          case Match of
            1: PairB := PairB + 75;
            2: PairA := PairA + 75;
          else ;
          end;
        end;
        if Y < 7 then begin
          Match := MatchOwner(CellMatchValue(X,Y) + CellMatchValue(X,Y+1), 2);
          case Match of
            1: PairB := PairB + 50;
            2: PairA := PairA + 50;
          else ;
          end;
        end;
        if (X < 7) and (Y < 7) then begin
          Match := MatchOwner(CellMatchValue(X,Y) + CellMatchValue(X+1,Y+1), 2);
          case Match of
            1: PairB := PairB + 25;
            2: PairA := PairA + 25;
          else ;
          end;
        end;
        if (X > 1) and (Y < 7) then begin
          Match := MatchOwner(CellMatchValue(X,Y) + CellMatchValue(X-1,Y+1), 2);
          case Match of
            1: PairB := PairB + 25;
            2: PairA := PairA + 25;
          else ;
          end;
        end;
        Y := Y + 1;
      end;
      X := X + 1;
    end;
  until Stable = True;
  for I := 1 to 8 do
    for J := 1 to 8 do begin
      Cell := Board[I,J];
      if (Cell < 5) and (Cell > 0) then ScoreA := ScoreA + 1
      else if (Cell < 9) and (Cell > 4) then ScoreB := ScoreB + 1;
    end;
  ScoreA := ScoreA + PairA;
  ScoreB := ScoreB + PairB;
  EvaluateTrialBoard := ScoreA - ScoreB;
end;

procedure SimulateBubbleEffects;
begin
  ResolveSpecialBubbles(1);
  CrushOverloadedBubbles(1);
end;


function ChooseComputerColumn: Integer;
var
  I, J, X, Y, Score, ReplyX, ReplyY: Integer;
  Values: array[1..8] of Integer;
  Columns: array[1..16] of Integer;
  Text1, Text2: string;
begin
  for I := 1 to 8 do
    for J := 1 to 8 do
      SavedBoard[I,J] := Board[I,J];
  for I := 1 to 8 do begin
    Columns[I] := I;
    Values[I] := 0;
  end;
  SearchScratch := 0;
  for X := 1 to 8 do begin
    Y := 8;
    while (Y > 0) and (Board[X,Y] = 0) do
      Y := Y - 1;
    Y := Y + 1;
    if Y > 0 then begin
      Board[X,Y] := CurrentBubble;
      Values[X] := 5000;
      for I := 1 to 8 do
        for J := 1 to 8 do
          TrialBoard[I,J] := Board[I,J];
      for ReplyX := 1 to 8 do begin
        ReplyY := 8;
        while (ReplyY > 0) and (Board[ReplyX,ReplyY] = 0) do
          ReplyY := ReplyY - 1;
        ReplyY := ReplyY + 1;
        if ReplyY > 0 then begin
          Board[ReplyX,ReplyY] := Player1Queue[1];
          SimulateBubbleEffects;
          Score := EvaluateTrialBoard;
          if Score < Values[X] then Values[X] := Score;
        end;
        for I := 1 to 8 do
          for J := 1 to 8 do
            Board[I,J] := TrialBoard[I,J];
      end;
    end;
    for I := 1 to 8 do
      for J := 1 to 8 do
        Board[I,J] := SavedBoard[I,J];
  end;
  for J := 1 to 8 do
    for I := 2 to 8 do
      if Values[I-1] < Values[I] then begin
        Score := Values[I-1];
        Values[I-1] := Values[I];
        Values[I] := Score;
        Score := Columns[I-1];
        Columns[I-1] := Columns[I];
        Columns[I] := Score;
      end;
  Score := Values[1];
  I := 2;
  while (Values[I] = Score) and (I < 9) do
    I := I + 1;
  I := I - 2;
  Score := Columns[Random(I) + 1];
  ChooseComputerColumn := Score;
end;

procedure SelectDropColumn;
var
  Column, Offset: Integer;
  Unused: array[1..2] of Integer;
  Target: Integer;
  Done, Chosen: Boolean;
begin
  while KeyPressed do
    if ReadKey = '' then;
  Column := DropColumn;
  Target := DropColumn;
  Done := False;
  Chosen := False;
  repeat
    if not Player1Turn and (PlayerCount = 1) then begin
      if not Chosen then begin
        Target := ChooseComputerColumn;
        Chosen := True;
      end;
      if Target <> DropColumn then
        if Target > DropColumn then Column := Column + 1
        else Column := Column - 1;
      if Target = Column then Done := True;
    end else
      case ReadKey of
        #75: if Column > 1 then Column := Column - 1;
        #77: if Column < 8 then Column := Column + 1;
        #80: if Board[DropColumn, 8] = 0 then Done := True;
        'q','Q': begin
          Player2Points := 5001;
          Player1Points := 5001;
        end;
      else
        ;
      end;
    Offset := (Column - DropColumn) * 32;
    Offset := -Offset;
    while Offset <> 0 do begin
      if Offset < 0 then Offset := Offset + 2
      else Offset := Offset - 2;
      Sprite(14, Column * 32 + Offset + 160, 32);
      case Column - DropColumn of
        -1: SpriteBar(CurrentBubble, Column * 32 + Offset + 160, 64,
              DropColumn * 32 + Offset + 160, 64, DropColumn * 32 + Offset + 162, 96);
         1: SpriteBar(CurrentBubble, Column * 32 + Offset + 160, 64,
              DropColumn * 32 + Offset + 189, 64, DropColumn * 32 + Offset + 191, 96);
      end;
    end;
    DropColumn := Column;
  until Done;
end;

procedure ShakeColumn(X: Integer);
var
  Row, Tile: Integer;
begin
  Sprite(17, X, 356);
  for Row := 8 downto 1 do
  begin
    Tile := Board[DropColumn, Row];
    if Tile > 0 then Sprite(Tile, X, (8 - Row) * 32 + 98)
  end;
  ScaledBar(X, 352, X + 32, 356);
  for Row := 1 to 8 do
  begin
    Tile := Board[DropColumn, Row];
    if Tile > 0 then Sprite(Tile, X, (8 - Row) * 32 + 96)
  end;
  Sprite(16, X, 356)
end;

procedure DropBubble;
var
  X, Unused, Row, Slot, TargetY, Y, OldY, DrawX, DrawY: Integer;
  Velocity: Real;
  Settled: Boolean;
begin
  SetFillStyle(SolidFill, Black);
  X := DropColumn * 32 + 160;
  Y := 64;
  Velocity := 0.1;
  Row := 8;
  while (Row > 0) and (Board[DropColumn, Row] = 0) do
    Row := Row - 1;
  Slot := Row + 1;
  Board[DropColumn, Slot] := CurrentBubble;
  TargetY := (9 - Slot) * 32 + 64;
  Settled := False;
  repeat
    if (Y > TargetY) and (Velocity >= 0.5) then begin
      Velocity := -(Velocity - 1.7);
      case CurrentBubble of
        1, 5, 10, 11: Sprite(15, X, Y);
        2, 3, 4: Sprite(19, X, Y);
        6, 7, 8: Sprite(20, X, Y);
        9, 12: Sprite(18, X, Y)
      end;
      Sound(1500);
      Delay(30);
      NoSound;
      ShakeColumn(X)
    end else
      Velocity := Velocity + 0.7;
    OldY := Y;
    Y := Y + Trunc(Velocity);
    if Y > TargetY then begin
      if GlueOption = 1 then Velocity := 0.1;
      Y := TargetY + 1
    end;
    DrawY := Y;
    DrawX := X;
    if Velocity > 0 then
      SpriteBar(CurrentBubble, DrawX, DrawY, DrawX, OldY - ScreenScale,
                DrawX + 32, DrawY - ScreenScale)
    else
      SpriteBar(CurrentBubble, DrawX, DrawY, DrawX, DrawY + 34 - ScreenScale * 2,
                DrawX + 32, OldY + 34 - ScreenScale * 2);
    if (Velocity < 0.5) and (Velocity > 0) and (TargetY - 1 < Y) then
      Settled := True
  until Settled
end;

procedure AwardPlayer1Points(Points: Integer);
var
  Unused: String;
begin
  if AllSameType = True then Points := Points * 3;
  Player1Points := Player1Points + Points;
  if SpeedOption = 1 then begin
    Player2Points := Player2Points - Points;
    if Player2Points < 0 then Player2Points := 1;
  end;
end;


procedure AwardPlayer2Points(Points: Integer);
var
  Unused: String;
begin
  if AllSameType = True then Points := Points * 3;
  Player2Points := Player2Points + Points;
  if SpeedOption = 1 then begin
    Player1Points := Player1Points - Points;
    if Player1Points < 0 then Player1Points := 1;
  end;
end;

procedure ClearAndScoreMatches;
var
  I, J, K: Integer;
  Scanning: Boolean;
begin
  repeat
    Scanning := True;
    I := 1;
    while (Scanning = True) and (I < 9) do begin
      J := 1;
      while (Scanning = True) and (J < 9) do begin
        if J < 7 then begin
          AllSameType := True;
          PreviousBubble := Board[I,J];
          K := MatchOwner(CellMatchValue(I,J) + CellMatchValue(I,J+1) + CellMatchValue(I,J+2), 3);
          if K > 0 then begin
            RemoveBubble(I,J,2);
            RemoveBubble(I,J,2);
            RemoveBubble(I,J,2);
            Scanning := False
          end;
          case K of
            1: AwardPlayer1Points(500);
            2: AwardPlayer2Points(500)
          else begin end
          end
        end;
        if I < 7 then begin
          AllSameType := True;
          PreviousBubble := Board[I,J];
          K := MatchOwner(CellMatchValue(I,J) + CellMatchValue(I+1,J) + CellMatchValue(I+2,J), 3);
          if K > 0 then begin
            RemoveBubble(I,J,2);
            RemoveBubble(I+1,J,2);
            RemoveBubble(I+2,J,2);
            Scanning := False
          end;
          case K of
            1: AwardPlayer1Points(750);
            2: AwardPlayer2Points(750)
          else begin end
          end
        end;
        if (I < 5) and (J < 7) then begin
          AllSameType := True;
          PreviousBubble := Board[I,J];
          K := MatchOwner(CellMatchValue(I,J) + CellMatchValue(I+1,J+1) + CellMatchValue(I+2,J+2) +
                     CellMatchValue(I+3,J+1) + CellMatchValue(I+4,J), 5);
          if K > 0 then begin
            RemoveBubble(I,J,2);
            RemoveBubble(I+1,J+1,2);
            RemoveBubble(I+2,J+2,2);
            RemoveBubble(I+3,J+1,2);
            RemoveBubble(I+4,J,2);
            Scanning := False
          end;
          case K of
            1: AwardPlayer1Points(2000);
            2: AwardPlayer2Points(2000)
          else begin end
          end
        end;
        if (I < 5) and (J > 1) then begin
          AllSameType := True;
          PreviousBubble := Board[I,J];
          K := MatchOwner(CellMatchValue(I,J) + CellMatchValue(I+1,J-1) + CellMatchValue(I+2,J-2) +
                     CellMatchValue(I+3,J-1) + CellMatchValue(I+4,J), 5);
          if K > 0 then begin
            RemoveBubble(I,J,2);
            RemoveBubble(I+1,J-1,2);
            RemoveBubble(I+2,J-2,2);
            RemoveBubble(I+3,J-1,2);
            RemoveBubble(I+4,J,2);
            Scanning := False
          end;
          case K of
            1: AwardPlayer1Points(2500);
            2: AwardPlayer2Points(2500)
          else begin end
          end
        end;
        if (I < 7) and (J < 7) then begin
          AllSameType := True;
          PreviousBubble := Board[I,J];
          K := MatchOwner(CellMatchValue(I,J) + CellMatchValue(I+1,J+1) + CellMatchValue(I+2,J+2), 3);
          if K > 0 then begin
            RemoveBubble(I,J,2);
            RemoveBubble(I+1,J+1,2);
            RemoveBubble(I+2,J+2,2);
            Scanning := False
          end;
          case K of
            1: AwardPlayer1Points(1000);
            2: AwardPlayer2Points(1000)
          else begin end
          end
        end;
        if (I < 7) and (J > 1) then begin
          AllSameType := True;
          PreviousBubble := Board[I,J];
          K := MatchOwner(CellMatchValue(I,J) + CellMatchValue(I+1,J-1) + CellMatchValue(I+2,J-2), 3);
          if K > 0 then begin
            RemoveBubble(I,J,2);
            RemoveBubble(I+1,J-1,2);
            RemoveBubble(I+2,J-2,2);
            Scanning := False
          end;
          case K of
            1: AwardPlayer1Points(1000);
            2: AwardPlayer2Points(1000)
          else begin end
          end
        end;
        J := J + 1
      end;
      I := I + 1
    end
  until Scanning = True;
  UpdateScoreboard
end;

procedure PlayRound;
var
  I: Integer;
begin
  Randomize;
  UpdateScoreboard;
  case Random(2) of
    0: Player1Turn := True;
    1: Player1Turn := False;
  end;
  for I := 1 to 12 do begin
    case Player1Turn of
      False: Player2Queue[6] := AdvanceBubbleQueue;
      True: Player1Queue[6] := AdvanceBubbleQueue;
    end;
    Player1Turn := not Player1Turn;
  end;
  Player1BubbleCount := 0;
  Player2BubbleCount := 0;
  repeat
    if not Player1Turn then CurrentBubble := Player2Queue[1]
    else CurrentBubble := Player1Queue[1];
    MoveBubbleToBoard;
    SelectDropColumn;
    DropBubble;
    ResolveSpecialBubbles(2);
    CrushOverloadedBubbles(2);
    ClearAndScoreMatches;
    case Player1Turn of
      False: Player2Queue[6] := AdvanceBubbleQueue;
      True: Player1Queue[6] := AdvanceBubbleQueue;
    end;
    Player1Turn := not Player1Turn;
  until GameOver;
end;

function MakeLowScoreSlot(Value: Integer): Integer;
var
  I, J, Position: Integer;
begin
  Position := 0;
  for I := 8 downto 1 do
    if Value < LowScores.Scores[I] then Position := I;
  if Position > 0 then
    for J := 7 downto I - 1 do
    begin
      LowScores.Scores[J + 1] := LowScores.Scores[J];
      LowScores.Names[J + 1] := LowScores.Names[J];
    end;
  MakeLowScoreSlot := Position;
end;


procedure EnterLowScoreName(Index, Value: Integer);
var
  Key: Char;
  Name: string;
  X: Integer;
begin
  Name := '';
  while Key <> #13 do
  begin
    Key := ReadKey;
    if (Key in [#32..#122]) and (Length(Name) < 10) then
    begin
      X := Length(Name) * 8 + 284;
      ScaledBar(X - 1, 224, X + 8, ScreenScale * 3 + 234);
      Shadow((Length(Name) + 1) * 8 + 275, 226, 2, 10, Key);
      Name := Name + Key;
    end;
    if Key = #8 then
    begin
      X := Length(Name) * 8 + 276;
      ScaledBar(X - 1, 224, X + 8, ScreenScale * 3 + 234);
      Delete(Name, Length(Name), 1);
    end;
  end;
  LowScores.Scores[Index] := Value;
  LowScores.Names[Index] := Name;
end;

procedure ShowResultAndSaveScores;
var
  X, Y, Rank: Integer;
begin
  case GameResult of
    1: begin
      Rank := MakeLowScoreSlot(Player1BubbleCount);
      if Rank > 0 then begin
        ScaledBar(204, 208, 437, ScreenScale * 3 + 218);
        Shadow(206, 210, 2, 10, 'Low bubble score name please:');
        EnterLowScoreName(Rank, Player1BubbleCount)
      end;
      for Y := 8 downto 1 do
        for X := 1 to 8 do
          Sprite(Random(4) + 5, X * 32 + 160, Y * 32 + 65)
    end;
    2: begin
      Rank := MakeLowScoreSlot(Player2BubbleCount);
      if Rank > 0 then
        if PlayerCount = 2 then begin
          ScaledBar(204, 208, 437, ScreenScale * 3 + 218);
          Shadow(206, 210, 2, 10, 'Low bubble score name please:');
          EnterLowScoreName(Rank, Player2BubbleCount)
        end else begin
          LowScores.Scores[Rank] := Player2BubbleCount;
          LowScores.Names[Rank] := 'Computer'
        end;
      for Y := 8 downto 1 do
        for X := 1 to 8 do
          Sprite(Random(4) + 1, X * 32 + 160, Y * 32 + 64)
    end;
    3:
      for Y := 8 downto 1 do
        for X := 1 to 8 do
          Sprite(Random(8) + 1, X * 32 + 160, Y * 32 + 64)
  end;
  if Rank > 0 then begin
    {$I-}
    Rewrite(LowScoreFile);
    {$I+}
    if IOResult = 0 then Write(LowScoreFile, LowScores)
  end
end;

procedure ShowNextInfoPage;
var I: Integer; S: string;
begin
 case InfoPage of
  1: begin
   Shadow(200,150,2,10,'   DYNAMIC ARTWORK PRESENTS');
   Shadow(200,166,4,12,'  B U B B L E  T R O U B L E');
   Shadow(200,182,2,10,'      Programing F.Dodd');
   Shadow(200,198,2,10,'    Graphics  J.Warburton');
   Shadow(200,230,2,10,'  Bubble team extrodinaires');
   Shadow(200,262,2,10,'Written with TURBO PASCAL 5.3');
  end;
  3: begin
   Shadow(200,150,2,10,' This    software   may    be');
   Shadow(200,166,2,10,'freely distributed under  the');
   Shadow(200,182,2,10,'following conditions :');
   Shadow(200,214,4,12,'1) That no  changes are  made');
   Shadow(200,230,4,12,'to the software.');
   Shadow(200,246,4,12,'2) That no charge is made for');
   Shadow(200,262,4,12,'the  software  with  out  the');
   Shadow(200,278,4,12,'permission of the authors.');
  end;
  4: begin
   Shadow(200,134,5,13,' A seperate  disk  containing');
   Shadow(200,150,5,13,'bubble trouble  V1.3 game and');
   Shadow(200,166,5,13,'complete   source   code, the');
   Shadow(200,182,5,13,'sprite editor & graphics libs');
   Shadow(200,198,5,13,'on  a  3.5"  or   5.25"  disk');
   Shadow(200,214,5,13,'may be obtained for  the VERY');
   Shadow(200,230,5,13,'modest price of '#156'5.00 from :');
   Shadow(200,262,7,15,'F.Dodd');
   Shadow(200,278,7,15,'39 Hamilton Road,Connahs Quay');
   Shadow(200,294,7,15,'Deeside, Clwyd, Wales.');
   Shadow(200,310,7,15,'Postcode: CH54XB');
  end;
  2: begin
   Shadow(210,135,2,10,'     LOW BUBBLE TABLE');
   for I:=1 to 8 do begin
    Shadow(250,I*16+150,2,10,LowScores.Names[I]);
    Str(LowScores.Scores[I],S);
    Shadow(350,I*16+150,4,12,S);
   end;
  end;
  5: begin
   Shadow(200,135,2,10,'Type   Bubble  Strength  Weight');
   Shadow(200,162,2,10,'Glass             8        1');
   Shadow(200,195,2,10,'Plastic           12       2');
   Shadow(200,228,2,10,'Rock              16       3');
   Shadow(200,261,2,10,'Metal             20       4');
   for I:=1 to 4 do Sprite(I,270,I*32+118+I);
  end;
  6: begin
   Shadow(200,135,2,10,'Type   Bubble  Destroys');
   Shadow(200,162,2,10,'Weight         Plastic & Glass');
   Shadow(200,195,2,10,'Fire           Plastic');
   Shadow(200,228,2,10,'Acid           Plastic & Metal');
   Shadow(200,261,2,10,'D/Unit         All bubbles');
   for I:=9 to 12 do Sprite(I,270,(I-8)*32+118+(I-8));
   Shadow(200,300,2,10,'The converter swaps all bubbles');
   Shadow(200,315,2,10,'colours');
   Sprite(13,270,320);
  end;
  7: begin
   Sprite(1,192,320);
   Sprite(1,192,288);
   Sprite(1,192,256);
   Shadow(220,150,2,10,'500 pts 1500 for same types');
  end;
  8: begin
   Sprite(1,192,320);
   Sprite(1,224,320);
   Sprite(1,256,320);
   Shadow(220,150,2,10,'750 pts 2250 for same types');
  end;
  9: begin
   Sprite(1,192,320);
   Sprite(1,224,288);
   Sprite(1,256,256);
   Sprite(1,320,256);
   Sprite(1,352,288);
   Sprite(1,384,320);
   Shadow(215,150,2,10,'1000 pts 3000 for same types');
  end;
  10: begin
   Sprite(1,192,320);
   Sprite(1,224,288);
   Sprite(1,256,256);
   Sprite(1,288,288);
   Sprite(1,320,320);
   Shadow(205,150,2,10,'2000 pts game for same types');
  end;
  11: begin
   Sprite(1,192,256);
   Sprite(1,224,288);
   Sprite(1,256,320);
   Sprite(1,288,288);
   Sprite(1,320,256);
   Shadow(205,150,2,10,'2500 pts game for same types');
  end;
 end;
 InfoPage:=InfoPage+1;
 if InfoPage>11 then InfoPage:=1
end;

procedure WaitForPageOrKey;
var N: Integer;
begin
 N:=200;
 while (N>0) and not KeyPressed do begin
   N:=N-1; Delay(50)
 end
end;

procedure ResetRoundAndShowPages;
var I,J: Integer;
begin
 SetFillStyle(1,0);
 ScaledBar(192,96,447,354-ScreenScale);
 ScaledBar(0,64,639,96-ScreenScale);
 GameOver:=False;
 GameResult:=0; Player2Points:=1; Player1Points:=1; Player1BubbleCount:=0; Player2BubbleCount:=0;
 UpdateScoreboard;
 for I:=1 to 8 do for J:=1 to 8 do Board[I,J]:=0;
 for I:=1 to 6 do begin Player2Queue[I]:=0; Player1Queue[I]:=0 end;
 InfoPage:=1;
 repeat
   ShowNextInfoPage; WaitForPageOrKey; ScaledBar(192,96,447,354-ScreenScale)
 until KeyPressed
end;

begin
  InitializeGraphics;
  ShowIntro;
  GameOver := False;
  DrawPlayfield;
  repeat
    ResetRoundAndShowPages;
    PlayRound;
    ShowResultAndSaveScores
  until not PlayAgain;
  CloseGraph
end.
