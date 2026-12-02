(call_expression
  function: (identifier) @fn
  (#match? @fn "^(gets|strcpy|strcat|sprintf|vsprintf)$")) @match
