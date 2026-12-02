(call
  receiver: (constant) @cls
  method: (identifier) @fn
  (#match? @cls "^(Marshal|YAML)$")
  (#eq? @fn "load")) @match
