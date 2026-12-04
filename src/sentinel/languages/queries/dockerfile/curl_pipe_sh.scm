(run_instruction
  (shell_command (shell_fragment) @cmd)
  (#match? @cmd "(curl|wget).*\\|.*(sh|bash)")) @match
