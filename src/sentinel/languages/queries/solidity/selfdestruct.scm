(call_expression
  function: (expression (identifier) @fn)
  (#match? @fn "^(selfdestruct|suicide)$")) @match
