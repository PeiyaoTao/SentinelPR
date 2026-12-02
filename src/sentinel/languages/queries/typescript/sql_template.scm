(call_expression
  function: (member_expression
    property: (property_identifier) @prop)
  arguments: (arguments [(template_string) (binary_expression)] @arg)
  (#match? @prop "^(query|execute|raw)$")) @match
