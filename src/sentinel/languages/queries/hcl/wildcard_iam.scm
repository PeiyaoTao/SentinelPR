(attribute
  (identifier) @k
  (expression) @val
  (#match? @k "^(policy|actions)$")
  (#match? @val "\\*")) @match
