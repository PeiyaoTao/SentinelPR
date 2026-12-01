(method_invocation
  name: (identifier) @method
  arguments: (argument_list (binary_expression) @arg)
  (#match? @method "^(executeQuery|executeUpdate|execute)$")) @match
