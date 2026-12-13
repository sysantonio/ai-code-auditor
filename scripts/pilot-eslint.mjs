// Explicit review-only rules. No project configs/plugins or fixes.
export default [{files:["**/*.js","**/*.mjs","**/*.cjs"],languageOptions:{ecmaVersion:"latest",sourceType:"module"},rules:{"no-unused-vars":"warn","no-unreachable":"error","no-dupe-keys":"error","no-dupe-args":"error","no-unsafe-finally":"error","no-constant-binary-expression":"error"}}];
