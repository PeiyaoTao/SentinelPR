(attribute
  (identifier) @k
  (expression (collection_value (tuple))) @val
  (#match? @k "^cidr_blocks$")
  (#match? @val "0\\.0\\.0\\.0/0")) @match
