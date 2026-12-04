(call_expression
  (navigation_expression
    suffix: (navigation_suffix suffix: (simple_identifier) @fn))
  (#match? @fn "^(assumingMemoryBound|bindMemory|withUnsafeMutableBytes)$")) @match
(call_expression
  (simple_identifier) @fn
  (#eq? @fn "unsafeBitCast")) @match
