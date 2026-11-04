// Temporário (teste do SAC no AR280). Apagar após o teste.
// Uso: node .ar280-sac.mjs on | off
const mode = process.argv[2];
if (mode !== 'on' && mode !== 'off') { console.error('uso: node .ar280-sac.mjs on|off'); process.exit(1); }
process.argv = [process.argv[0], 'arcfg', 'edit-config', 'qos-mqc sac global-config', `sa-enable ${mode === 'on'}`, 'commit', 'display this', 'return'];
await import('file:///C:/Users/luigh/AppData/Local/Temp/claude/0863b8fe3debfbb8/10336daa-21fe-42b3-a35e-51ec1d7f7284/scratchpad/sshlib/arcfg.mjs');
