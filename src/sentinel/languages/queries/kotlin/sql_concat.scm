(call_expression
  (navigation_expression
    (navigation_suffix (simple_identifier) @fn))
  (#match? @fn "^(rawQuery|execSQL|executeQuery|executeUpdate|createQuery|createNativeQuery)$")) @match
