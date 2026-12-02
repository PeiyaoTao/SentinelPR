(call_expression
  function: (field_expression
    field: (field_identifier) @method)
  (#match? @method "^(unwrap|expect)$")) @match
