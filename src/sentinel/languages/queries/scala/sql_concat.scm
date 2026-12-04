(call_expression
  function: (field_expression field: (identifier) @fn)
  (#match? @fn "^(execute|executeQuery|executeUpdate|prepareStatement)$")) @match
