(pipeline
  (command name: (command_name (word) @dl))
  (command name: (command_name (word) @sh))
  (#match? @dl "^(curl|wget)$")
  (#match? @sh "^(sh|bash|zsh)$")) @match
