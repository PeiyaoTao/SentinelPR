(call_expression
  function: (selector_expression
    operand: (identifier) @pkg
    field: (field_identifier) @fn)
  arguments: (argument_list) @args
  (#eq? @pkg "exec")
  (#match? @fn "^(Command|CommandContext)$")) @match
