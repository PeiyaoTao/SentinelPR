[
  (object_creation_expression
    type: (identifier) @cls
    arguments: (argument_list) @args
    (#eq? @cls "SqlCommand")) @match
  (invocation_expression
    function: (member_access_expression
      name: (identifier) @fn)
    arguments: (argument_list) @args
    (#match? @fn "^(ExecuteSqlRaw|FromSqlRaw)$")) @match
]
