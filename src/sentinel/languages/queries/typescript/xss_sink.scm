(assignment_expression
  left: (member_expression
    property: (property_identifier) @prop)
  right: (_) @rhs
  (#match? @prop "^(innerHTML|outerHTML)$")) @match
