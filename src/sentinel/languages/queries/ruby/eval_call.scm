(call
  method: (identifier) @fn
  arguments: (argument_list) @args
  (#match? @fn "^(eval|instance_eval|class_eval|module_eval)$")) @match
