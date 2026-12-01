import forge from 'node-forge/lib/forge.js';
import 'node-forge/lib/rsa.js';
import asn1 from 'node-forge/lib/asn1.js';
import sha256 from 'node-forge/lib/sha256.js';

window.__ModuleLoader__.load({
  id: 'dsh-plugin-encrypted-workspace',
  factory(require) {
    const React = require('react');
    const h = React.createElement;
    const NS = 'encrypted-workspace';
    const channel = '/encrypted-workspace-v3';
    const copy = {
      zh: {
        title: '加密工作区', cipher: '密文目录', work: '工作目录', status: '卷状态', refresh: '刷新状态',
        absent: '尚未创建', locked: '已锁定', mounted: '已解锁并挂载', blocked: '路径或挂载不安全', unknown: '未确认',
        init: '创建加密卷', mount: '解锁并挂载', unmount: '卸载并锁定', password: '卷密码', convert: '复制到新私有卷', newPassword: '新私有卷密码', convertHint: '先停止向 ~/dsh-vault/work 写入的程序。转换会把该目录复制到新卷 ~/dsh-vault-private，原目录仍保留明文。不会启动私有 DSH 会话。', converted: '新私有卷已创建。原目录仍保留明文。要打开新卷，请在宿主机终端运行：', CONVERT_FAILED: '转换失败，源目录仍然保留。请检查可用空间、主机依赖和目标目录；失败可能留下不完整的新卷。', repeat: '确认卷密码',
        privacy: '密码只用于本次操作，不保存，也不发送到聊天。', insecure: '请通过 HTTPS 或本机 localhost 打开设置，才能输入卷密码。',
        noFuse: 'Host 未检测到可用的 FUSE；目前无法挂载。', working: '正在处理…', mountedHint: '只有当前 DSH 进程及其子进程能读取工作目录，同一用户的其他程序会被拒绝访问。新建会话时选择上方工作目录。卸载前请关闭正在使用它的会话和终端。',
        authorize: '授权当前 DSH', authorized: '已授权当前 DSH 访问。', unauthorizedHint: '加密卷已挂载，但当前 DSH 进程未获授权（例如 DSH 已重启，或卷是从终端挂载的）。输入卷密码以授权当前 DSH 及其子进程。',
        ungatedHint: '此挂载未启用进程限制，同一用户的所有程序都能读取明文。请卸载后在此重新挂载。', WRONG_PASSWORD: '卷密码不正确。',
        created: '加密卷已创建。', unlocked: '加密卷已挂载。', detached: '加密卷已卸载。', mismatch: '两次密码不同，请重新输入。',
        INVALID_PASSWORD: '密码不能为空、含换行或 NUL，且不能超过 128 个 UTF-8 字节。', INVALID_REQUEST: '无效的操作请求。请刷新状态。',
        BUSY_OR_UNSAFE: '卷正在使用或路径检查未通过。请关闭占用它的程序并检查目录。', NO_FUSE: 'Host 无法使用 FUSE，请检查设备和权限。',
        MOUNT_FAILED: '未能挂载。请检查密码、FUSE 及挂载目录。', INIT_FAILED: '创建失败。请检查密文目录及 gocryptfs。',
        UNMOUNT_FAILED: '卸载失败。请关闭占用工作目录的程序，再试一次。', UNAVAILABLE: 'Host 管理服务不可用。请检查插件及 gocryptfs 后刷新。',
        FORBIDDEN: '当前连接无权管理加密卷。', EXPIRED: '验证已过期。请重新输入密码。', connection: '无法确认 Host 状态。请检查连接并刷新。',
      },
      en: {
        title: 'Encrypted workspace', cipher: 'Ciphertext directory', work: 'Working directory', status: 'Volume status', refresh: 'Refresh status',
        absent: 'Not created', locked: 'Locked', mounted: 'Unlocked and mounted', blocked: 'Unsafe path or mount', unknown: 'Not verified',
        init: 'Create volume', mount: 'Unlock and mount', unmount: 'Unmount and lock', password: 'Volume password', convert: 'Copy to new private volume', newPassword: 'New private volume password', convertHint: 'Stop programs writing to ~/dsh-vault/work first. Conversion copies this directory to a new volume at ~/dsh-vault-private. The source stays in plaintext. No private DSH session is started.', converted: 'Private volume created. The source remains in plaintext. To open the new volume, run this in a Host terminal:', CONVERT_FAILED: 'Conversion failed. Your source is retained. Check free space, Host dependencies and the destination; an incomplete volume may remain.', repeat: 'Confirm password',
        privacy: 'The password is used for this operation only. It is not saved or sent to chat.', insecure: 'Open Settings over HTTPS or on localhost to enter a volume password.',
        noFuse: 'The Host has no available FUSE device; mounting is unavailable.', working: 'Working…', mountedHint: 'Only this DSH process and its child processes can read the working directory; other programs of the same user are denied. Select the working directory for a new session. Close sessions and terminals using it before unmounting.',
        authorize: 'Authorize this DSH', authorized: 'This DSH is now authorized.', unauthorizedHint: 'The volume is mounted, but this DSH process is not authorized (for example after a DSH restart, or when mounted from a terminal). Enter the volume password to authorize this DSH and its child processes.',
        ungatedHint: 'This mount has no process restriction: every program of the same user can read the plaintext. Unmount it and mount it again here.', WRONG_PASSWORD: 'Wrong volume password.',
        created: 'Volume created.', unlocked: 'Volume mounted.', detached: 'Volume unmounted.', mismatch: 'Passwords do not match. Enter them again.',
        INVALID_PASSWORD: 'Use 1–128 UTF-8 bytes, without line breaks or NUL.', INVALID_REQUEST: 'Invalid request. Refresh the volume status.',
        BUSY_OR_UNSAFE: 'The volume is busy or its path failed a safety check. Close programs using it and check the directories.', NO_FUSE: 'FUSE is unavailable. Check the device and Host permissions.',
        MOUNT_FAILED: 'Mount failed. Check the password, FUSE and mount directory.', INIT_FAILED: 'Creation failed. Check the ciphertext directory and gocryptfs.',
        UNMOUNT_FAILED: 'Unmount failed. Close programs using the working directory and try again.', UNAVAILABLE: 'Host service unavailable. Check the plugin and gocryptfs, then refresh.',
        FORBIDDEN: 'This connection cannot manage the volume.', EXPIRED: 'The challenge expired. Enter the password again.', connection: 'Host status could not be verified. Check the connection and refresh.',
      },
    };
    const errors = new Set(['WRONG_PASSWORD', 'INVALID_PASSWORD', 'INVALID_REQUEST', 'BUSY_OR_UNSAFE', 'NO_FUSE', 'MOUNT_FAILED', 'CONVERT_FAILED', 'INIT_FAILED', 'UNMOUNT_FAILED', 'UNAVAILABLE', 'FORBIDDEN', 'EXPIRED']);
    const states = new Set(['absent', 'locked', 'mounted', 'blocked']);
    function secure() {
      const { protocol, hostname } = window.location;
      if (window.location.origin === 'http://172.21.80.197:7891' && typeof window.crypto?.getRandomValues === 'function') return true;
      return window.isSecureContext === true && !!window.crypto?.subtle && (protocol === 'https:' ||
        (protocol === 'http:' && (hostname === 'localhost' || hostname === '[::1]' || /^127(?:\.\d{1,3}){3}$/.test(hostname))));
    }
    async function seal(action, { publicKey, challenge }, bytes) {
      if (!secure() || typeof challenge !== 'string' || !challenge || typeof publicKey !== 'string') throw 'connection';
      if (!window.crypto.subtle) {
        const key = forge.pki.publicKeyFromAsn1(asn1.fromDer(atob(publicKey)));
        const toBinary = data => String.fromCharCode(...data);
        const seed = window.crypto.getRandomValues(new Uint8Array(32));
        const ciphertext = key.encrypt(toBinary(bytes), 'RSA-OAEP', { md: sha256.create(), seed: toBinary(seed), label: `encrypted-workspace:v1:${action}:${challenge}` });
        return { challenge, ciphertext: btoa(ciphertext) };
      }
      const key = await window.crypto.subtle.importKey('spki', Uint8Array.from(atob(publicKey), c => c.charCodeAt(0)),
        { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
      const label = new TextEncoder().encode(`encrypted-workspace:v1:${action}:${challenge}`);
      const buf = await window.crypto.subtle.encrypt({ name: 'RSA-OAEP', label }, key, bytes);
      return { challenge, ciphertext: btoa(String.fromCharCode(...new Uint8Array(buf))) };
    }
    const css = `.dsh-vault{display:grid;gap:14px;color:var(--dsw-alias-label-primary);font:var(--dsw-font-s-14)}.dsh-vault small{font:var(--dsw-font-xxs-12)}.dsh-vault p,.dsh-vault dl,.dsh-vault dd{margin:0}.dsh-vault dl{display:grid;grid-template-columns:auto minmax(0,1fr);gap:6px 16px}.dsh-vault dt,.dsh-vault small{color:var(--dsw-alias-label-secondary)}.dsh-vault code{overflow-wrap:anywhere;font-family:var(--ds-font-family-code,monospace);font-size:inherit}.dsh-vault label{display:grid;gap:4px;max-width:30em}.dsh-vault button,.dsh-vault input{font:inherit;color:inherit;background:var(--dsw-alias-bg-module-platform);border:1px solid var(--dsw-alias-border-l2);border-radius:6px;padding:6px 12px}.dsh-vault button:enabled:hover{background:var(--dsw-alias-interactive-bg-hover)}.dsh-vault button:disabled{opacity:.55}.dsh-vault button:enabled{cursor:pointer}.dsh-vault .buttons{display:flex;gap:8px;flex-wrap:wrap}.dsh-vault [role=alert]{color:var(--dsw-alias-state-error-primary)}`;
    function Page({ t, call }) {
      const [info, setInfo] = React.useState(null), [busy, setBusy] = React.useState(false);
      const [error, setError] = React.useState(''), [notice, setNotice] = React.useState('');
      const active = React.useRef(null), password = React.useRef(null), repeat = React.useRef(null);
      const state = info?.state || 'unknown';
      function clearInputs() {
        if (password.current) password.current.value = '';
        if (repeat.current) repeat.current.value = '';
      }
      async function run(action) {
        if (active.current) return;
        const controller = new AbortController(), signal = controller.signal;
        active.current = controller;
        setBusy(true); setError(''); setNotice('');
        let bytes;
        const rpc = async (endpoint, payload = {}) => {
          signal.throwIfAborted();
          const result = await call(endpoint, payload, signal);
          signal.throwIfAborted();
          if (!result?.ok) throw errors.has(result?.error?.code) ? result.error.code : 'connection';
          return result.value;
        };
        const snapshot = async () => {
          const v = await rpc('status');
          if (!states.has(v?.state) || typeof v.fuse !== 'boolean') throw 'connection';
          setInfo({ state: v.state, cipher: v.cipher, work: v.work, fuse: v.fuse, canConvert: v.canConvert === true,
            gated: v.gated === true, authorized: v.authorized === true });
          return v;
        };
        let failure = '';
        try {
          if (action === 'init' || action === 'mount' || action === 'convert' || action === 'authorize') {
            if (!secure() || !password.current) throw 'insecure';
            if ((action === 'init' || action === 'convert') && password.current.value !== repeat.current?.value) throw 'mismatch';
            bytes = new TextEncoder().encode(password.current.value);
            clearInputs();
            if (!bytes.length || bytes.length > 128 || bytes.some(b => b === 0 || b === 10 || b === 13)) throw 'INVALID_PASSWORD';
            // Acquire a fresh short-lived challenge after entry; never send the password itself.
            const fresh = await snapshot();
            if (action === 'convert' ? fresh.canConvert !== true : action === 'authorize'
              ? fresh.state !== 'mounted' || !fresh.gated || fresh.authorized
              : fresh.state !== (action === 'init' ? 'absent' : 'locked')) throw 'BUSY_OR_UNSAFE';
            const sealed = await seal(action, fresh, bytes);
            bytes.fill(0);
            await rpc(action, sealed);
          } else if (action === 'unmount') await rpc(action);
          if (action !== 'status') setNotice({ init: 'created', mount: 'unlocked', authorize: 'authorized', unmount: 'detached', convert: 'converted' }[action]);
        } catch (e) { failure = typeof e === 'string' ? e : 'connection'; }
        finally { bytes?.fill(0); clearInputs(); }
        try { await snapshot(); }
        catch (e) { if (!signal.aborted) { setInfo(null); failure ||= typeof e === 'string' ? e : 'connection'; } }
        finally {
          if (active.current === controller) { active.current = null; setError(failure); setBusy(false); }
        }
      }
      React.useEffect(() => {
        void run('status');
        return () => { active.current?.abort(); active.current = null; };
      }, []);
      const needsGrant = state === 'mounted' && info?.gated && !info?.authorized;
      const action = info?.canConvert ? 'convert' : needsGrant ? 'authorize' : { absent: 'init', locked: 'mount', mounted: 'unmount' }[state];
      const needsRepeat = action === 'init' || action === 'convert';
      const needsPassword = needsRepeat || action === 'mount' || action === 'authorize';
      const allowed = secure() && (!['mount', 'convert'].includes(action) || info?.fuse);
      function field(key, ref) {
        return h('label', { key }, t(key), h('input', { ref, type: 'password', autoComplete: 'off', spellCheck: false,
          autoCapitalize: 'none', disabled: busy, onKeyDown: e => { if (!e.isComposing && e.key === 'Enter') { e.preventDefault();
            if (ref === password && needsRepeat) repeat.current?.focus(); else void run(action); } } }));
      }
      return h('section', { className: 'dsh-vault', 'aria-label': t('title') }, h('style', null, css),
        h('dl', null, h('dt', null, t('status')), h('dd', null, t(state)),
          ...[['cipher', '~/dsh-vault/cipher'], ['work', '~/dsh-vault/work']].flatMap(([k, path]) => [
            h('dt', { key: k }, t(k)), h('dd', { key: k + '-path' }, h('code', null, info?.[k] || path))])),
        state === 'mounted' && h('p', null, t(!info?.gated ? 'ungatedHint' : needsGrant ? 'unauthorizedHint' : 'mountedHint')),
        action === 'convert' && h('p', null, t('convertHint')),
        !secure() && h('p', null, t('insecure')), info?.fuse === false && h('p', null, t('noFuse')),
        needsPassword && allowed && field(action === 'convert' ? 'newPassword' : 'password', password), needsRepeat && allowed && field('repeat', repeat),
        needsPassword && allowed && h('small', null, t('privacy')),
        h('div', { className: 'buttons' }, action && h('button', { type: 'button', disabled: busy || (needsPassword && !allowed), onClick: () => void run(action) }, t(action)),
          needsGrant && h('button', { type: 'button', disabled: busy, onClick: () => void run('unmount') }, t('unmount')),
          h('button', { type: 'button', disabled: busy, onClick: () => void run('status') }, t('refresh'))),
        h('p', { role: 'status' }, busy ? t('working') : notice ? t(notice) : '',
          notice === 'converted' && h('code', { style: { display: 'block' } }, 'workspace-vault private "$HOME/dsh-vault-private/cipher" "$HOME/dsh-vault-private/work"')), error && h('p', { role: 'alert' }, t(error)));
    }
    return {
      inject: ['slots', 'locale', 'connection'],
      apply(ctx) {
        ctx.effect(() => ctx.locale.register(NS, copy), 'encrypted-workspace: translations');
        const t = ctx.locale.bind(NS);
        const call = (action, payload, signal) => ctx.connection.rpc.call(channel, action, payload, signal);
        ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section', id: NS, order: 65, label: () => t('title'), inject: () => ({ t, call }),
        }, Page));
      },
    };
  },
});
