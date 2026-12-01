[
  (call_expression
    function: (identifier) @fn
    (#eq? @fn "eval")) @match
  (new_expression
    constructor: (identifier) @ctor
    (#eq? @ctor "Function")) @match
]
