(call
  target: (dot left: (alias) @mod right: (identifier) @fn)
  (#eq? @mod "System")
  (#eq? @fn "cmd")) @match
