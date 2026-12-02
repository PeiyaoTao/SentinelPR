(call_expression
  function: (identifier) @fn
  arguments: (argument_list) @args
  (#match? @fn "^(printf|fprintf|snprintf|vprintf)$")) @match
