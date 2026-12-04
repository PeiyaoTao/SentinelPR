(call_expression
  (navigation_expression
    (navigation_suffix (simple_identifier) @fn))
  (#match? @fn "^exec$")) @match
(call_expression
  (simple_identifier) @fn
  (#match? @fn "^ProcessBuilder$")) @match
