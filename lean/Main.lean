import Qday
open Qday

def parseSlot? : Char → Option Slot
  | 'C' => some .onCurve | 'O' => some .offCurve | 'U' => some .unsignable | _ => none

def parseAddr? (s : String) : Option Addr :=
  match s with
  | "C" => some .onCurve | "O" => some .offCurve | "U" => some .unsignable | "A" => some .absent
  | _ =>
    if s.startsWith "M" then
      match (s.drop 1).toString.splitOn ":" with
      | [m, sl] => do
        let m ← m.toNat?
        let slots ← (String.toList sl).mapM parseSlot?
        pure (.multisig m slots)
      | _ => none
    else none

def parseBool? : String → Option Bool | "1" => some true | "0" => some false | _ => none

def parseFacts? (line : String) : Option Facts :=
  match line.trimAscii.toString.splitOn " " with
  | ["none"] => some .noAccount
  | ["other"] => some .other
  | ["tokunparsed"] => some .tokenUnparsed
  | ["wallet", a, d] => do pure (.wallet (← parseAddr? a) (← parseBool? d))
  | ["tokinactive", a] => do pure (.tokenInactive (← parseAddr? a))
  | ["tokactive", "-"] => some (.tokenActive [])
  | ["tokactive", rs] => do pure (.tokenActive (← (rs.splitOn ",").mapM parseAddr?))
  | ["mint", a, b, c, d] => do pure (.mint (← parseAddr? a) (← parseAddr? b) (← parseBool? c) (← parseBool? d))
  | ["program", a] => do pure (.program (← parseAddr? a))
  | _ => none

def showP : Planned → String
  | .attack i => s!"attack {i}"
  | .indirect => "indirect" | .safe => "safe" | .unknown => "unknown"

partial def loop (h : IO.FS.Stream) (out : IO.FS.Stream) : IO Unit := do
  let line ← h.getLine
  if line.isEmpty then return
  if line.trimAscii.isEmpty then loop h out else
  match parseFacts? line with
  | some f => out.putStrLn (showP (plan f))
  | none => out.putStrLn "parse-error"
  loop h out

def main : IO Unit := do
  loop (← IO.getStdin) (← IO.getStdout)
