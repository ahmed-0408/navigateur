// Pont sécurisé entre l'interface (renderer) et le processus principal.
// L'interface n'a pas accès à Node : elle ne peut appeler QUE les canaux listés ici.
const { contextBridge, ipcRenderer } = require('electron');

const CALLS = [
  'tab:new', 'tab:close', 'tab:activate', 'tab:navigate',
  'nav:back', 'nav:forward', 'nav:reload', 'nav:stop', 'nav:home',
  'bookmark:toggle', 'bookmark:list', 'bookmark:remove', 'history:list', 'history:clear',
  'theme:get', 'theme:set',
  'net:list', 'insp:dns', 'insp:dnsRaw', 'insp:tls', 'insp:http', 'insp:audit', 'insp:server',
  'storage:info', 'storage:clearCookies', 'storage:clearCache',
];
const EVENTS = ['tab:update', 'tab:active', 'tab:closed', 'shortcut', 'net:entry'];

contextBridge.exposeInMainWorld('api', {
  call: (ch, ...args) => (CALLS.includes(ch) ? ipcRenderer.invoke(ch, ...args) : Promise.reject(new Error('Canal interdit : ' + ch))),
  on: (ch, cb) => { if (EVENTS.includes(ch)) ipcRenderer.on(ch, (_e, data) => cb(data)); },
  setBounds: (rect) => ipcRenderer.send('view:bounds', rect),
});
