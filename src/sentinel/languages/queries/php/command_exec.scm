(function_call_expression
  function: (name) @fn
  arguments: (arguments) @args
  (#match? @fn "^(exec|shell_exec|system|passthru|proc_open)$")) @match
