(call
  target: (dot left: (alias) @mod right: (identifier) @fn)
  (#eq? @mod "Code")
  (#match? @fn "^(eval_string|eval_quoted|eval_file)$")) @match
