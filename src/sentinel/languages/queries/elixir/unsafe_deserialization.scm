(call
  target: (dot left: (atom) @mod right: (identifier) @fn)
  (#eq? @mod ":erlang")
  (#eq? @fn "binary_to_term")) @match
