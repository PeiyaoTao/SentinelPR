(call_expression
  function: (scoped_identifier
    path: (identifier) @cls
    name: (identifier) @fn)
  arguments: (arguments (string_literal) @shell)
  (#eq? @cls "Command")
  (#eq? @fn "new")) @match
