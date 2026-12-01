[
  (call_expression
    function: (identifier) @fn
    arguments: (arguments [(template_string) (binary_expression)] @arg)
    (#match? @fn "^(exec|execSync)$")) @match
  (call_expression
    function: (member_expression
      object: (identifier) @obj
      property: (property_identifier) @prop)
    arguments: (arguments [(template_string) (binary_expression)] @arg)
    (#eq? @obj "child_process")
    (#match? @prop "^(exec|execSync)$")) @match
]
