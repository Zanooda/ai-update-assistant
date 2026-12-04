import { useEffect, useState } from 'react';
import { CheckCircle2, KeyRound, Pencil, Plus, Shield, Trash2, Wifi, XCircle } from 'lucide-react';
import { api } from '../api/client';
import { JumphostChainPill } from '../components/Badges';
import type { ConnectionTestResponse, Credential, CredentialKind } from '../types';

const KIND_LABELS: Record<CredentialKind, string> = {
  ssh: 'SSH / Bastion Jumphost',
  kubeconfig: 'Kubernetes Kubeconfig',
  docker_tls: 'Docker TLS',
  hypervisor_proxmox: 'Proxmox VE API',
  hypervisor_hetzner: 'Hetzner Cloud API',
  ai_provider: 'OpenAI-Compatible AI',
};

export function CredentialsPage() {
  const [creds, setCreds] = useState<Credential[]>([]);
  const [showModal, setShowModal] = useState(false);
  const [editingCred, setEditingCred] = useState<Credential | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, ConnectionTestResponse>>({});
  const [error, setError] = useState('');

  // Form fields
  const [name, setName] = useState('');
  const [kind, setKind] = useState<CredentialKind>('ssh');
  const [description, setDescription] = useState('');
  const [jumphostId, setJumphostId] = useState('');

  // SSH fields
  const [host, setHost] = useState('');
  const [port, setPort] = useState('22');
  const [username, setUsername] = useState('root');
  const [password, setPassword] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [sudoPassword, setSudoPassword] = useState('');

  // Kubeconfig
  const [kubeconfigYaml, setKubeconfigYaml] = useState('');
  const [kubeContext, setKubeContext] = useState('');

  // Proxmox
  const [pveUrl, setPveUrl] = useState('https://pve.local:8006');
  const [pveTokenId, setPveTokenId] = useState('');
  const [pveTokenSecret, setPveTokenSecret] = useState('');
  const [pveVerifySsl, setPveVerifySsl] = useState(false);

  // Hetzner
  const [hetznerToken, setHetznerToken] = useState('');

  // AI provider
  const [aiBaseUrl, setAiBaseUrl] = useState('https://api.openai.com/v1');
  const [aiApiKey, setAiApiKey] = useState('');
  const [aiModel, setAiModel] = useState('gpt-4o');

  const load = async () => {
    try {
      setCreds(await api.listCredentials());
    } catch (err: any) {
      setError(err.message);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const sshCreds = creds.filter((c) => c.kind === 'ssh');

  const resetForm = () => {
    setName('');
    setDescription('');
    setJumphostId('');
    setHost('');
    setPort('22');
    setUsername('root');
    setPassword('');
    setPrivateKey('');
    setPassphrase('');
    setSudoPassword('');
    setKubeconfigYaml('');
    setKubeContext('');
    setPveTokenId('');
    setPveTokenSecret('');
    setHetznerToken('');
    setAiApiKey('');
  };

  const openCreateModal = () => {
    setEditingCred(null);
    resetForm();
    setKind('ssh');
    setShowModal(true);
  };

  const openEditModal = (c: Credential) => {
    setEditingCred(c);
    resetForm();
    setName(c.name);
    setKind(c.kind);
    setDescription(c.description || '');
    setJumphostId(c.jumphost_credential_id || '');
    if (c.kind === 'ssh') {
      setHost(c.metadata_json.host || '');
      setPort(String(c.metadata_json.port || 22));
      setUsername(c.metadata_json.username || 'root');
    } else if (c.kind === 'kubeconfig') {
      setKubeContext(c.metadata_json.context || '');
    } else if (c.kind === 'hypervisor_proxmox') {
      setPveUrl(c.metadata_json.api_url || 'https://pve.local:8006');
      setPveTokenId(c.metadata_json.token_id || '');
      setPveVerifySsl(Boolean(c.metadata_json.verify_ssl));
    } else if (c.kind === 'ai_provider') {
      setAiBaseUrl(c.metadata_json.base_url || 'https://api.openai.com/v1');
      setAiModel(c.metadata_json.model || 'gpt-4o');
    }
    setShowModal(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    let secret_payload: Record<string, any> = {};
    if (kind === 'ssh') {
      secret_payload = {
        host: host.trim() || undefined,
        port: Number(port) || 22,
        username: username.trim() || 'root',
        password: password || undefined,
        private_key: privateKey || undefined,
        passphrase: passphrase || undefined,
        sudo_password: sudoPassword || undefined,
      };
    } else if (kind === 'kubeconfig') {
      secret_payload = {
        kubeconfig_yaml: kubeconfigYaml || undefined,
        context: kubeContext.trim() || undefined,
      };
    } else if (kind === 'hypervisor_proxmox') {
      secret_payload = {
        api_url: pveUrl.trim(),
        token_id: pveTokenId.trim(),
        token_secret: pveTokenSecret.trim() || undefined,
        verify_ssl: pveVerifySsl,
      };
    } else if (kind === 'hypervisor_hetzner') {
      secret_payload = { api_token: hetznerToken.trim() || undefined };
    } else if (kind === 'ai_provider') {
      secret_payload = {
        base_url: aiBaseUrl.trim(),
        api_key: aiApiKey.trim() || undefined,
        model: aiModel.trim(),
      };
    }

    try {
      if (editingCred) {
        await api.updateCredential(editingCred.id, {
          name: name.trim(),
          description: description.trim(),
          jumphost_credential_id: jumphostId || null,
          clear_jumphost: !jumphostId,
          secret_payload,
        });
      } else {
        await api.createCredential({
          name: name.trim(),
          kind,
          description: description.trim(),
          jumphost_credential_id: jumphostId || null,
          secret_payload,
        });
      }
      setShowModal(false);
      setEditingCred(null);
      resetForm();
      await load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleDelete = async (id: string) => {
    if (!confirm('Delete this encrypted credential from the vault?')) return;
    await api.deleteCredential(id);
    await load();
  };

  const handleTest = async (id: string) => {
    setTestingId(id);
    try {
      const res = await api.testCredential(id);
      setTestResults((prev) => ({ ...prev, [id]: res }));
    } catch (err: any) {
      setTestResults((prev) => ({
        ...prev,
        [id]: { ok: false, message: err.message, latency_ms: null, hops: [], details: {} },
      }));
    } finally {
      setTestingId(null);
    }
  };

  const inputCls =
    'w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-sm text-slate-900 focus:outline-none focus:border-blue-600';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">Encrypted Credentials Vault</h1>
          <p className="text-sm text-slate-500 mt-0.5">
            AES-256-GCM encrypted SSH keys, multi-hop SSH jumphosts, kubeconfigs, and hypervisor tokens.
          </p>
        </div>
        <button
          onClick={openCreateModal}
          className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-xs font-semibold text-white flex items-center gap-2"
        >
          <Plus className="w-4 h-4" />
          Add Credential
        </button>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">{error}</div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {creds.length === 0 ? (
          <div className="col-span-full p-10 rounded-xl bg-surface border border-slate-200 text-center text-sm text-slate-500">
            No credentials stored yet. Add an SSH bastion/jumphost, host credential, kubeconfig, or hypervisor API token.
          </div>
        ) : (
          creds.map((c) => {
            const tr = testResults[c.id];
            return (
              <div key={c.id} className="p-5 rounded-xl bg-surface border border-slate-200 shadow-card flex flex-col justify-between gap-4">
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <div className="w-8 h-8 rounded-lg bg-slate-100 border border-slate-200 flex items-center justify-center">
                        <KeyRound className="w-4 h-4 text-slate-700" />
                      </div>
                      <div>
                        <div className="font-semibold text-sm text-slate-900">{c.name}</div>
                        <div className="text-[11px] text-slate-500">{KIND_LABELS[c.kind] || c.kind}</div>
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        onClick={() => handleTest(c.id)}
                        disabled={testingId === c.id}
                        className="px-2.5 py-1.5 rounded-md bg-surface hover:bg-slate-100 text-xs text-slate-700 flex items-center gap-1.5 border border-slate-300"
                      >
                        <Wifi className="w-3.5 h-3.5" />
                        {testingId === c.id ? 'Testing...' : 'Test'}
                      </button>
                      <button
                        onClick={() => openEditModal(c)}
                        className="p-1.5 rounded-md text-slate-500 hover:text-blue-700 hover:bg-slate-100"
                        title="Edit / rotate credential"
                      >
                        <Pencil className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => handleDelete(c.id)}
                        className="p-1.5 rounded-md text-slate-400 hover:text-red-600 hover:bg-slate-100"
                        title="Delete"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>

                  {c.description && <p className="text-xs text-slate-500 mt-2">{c.description}</p>}

                  <div className="mt-3 space-y-1.5 text-xs">
                    {c.kind === 'ssh' && (
                      <div className="text-slate-700 font-mono">
                        {c.metadata_json.username || 'root'}@{c.metadata_json.host || '(set per target)'}:
                        {c.metadata_json.port || 22}{' '}
                        <span className="text-slate-400">({c.metadata_json.auth_method || 'key'})</span>
                      </div>
                    )}
                    {c.kind === 'hypervisor_proxmox' && (
                      <div className="text-slate-700 font-mono">
                        {c.metadata_json.api_url} · {c.metadata_json.token_id}
                      </div>
                    )}
                    {c.kind === 'kubeconfig' && (
                      <div className="text-slate-700 flex items-center gap-1.5">
                        <Shield className="w-3.5 h-3.5 text-emerald-600" />
                        Encrypted kubeconfig YAML stored
                      </div>
                    )}
                    {c.jumphost_chain.length > 0 && (
                      <div className="flex items-center gap-2 pt-1">
                        <span className="text-[11px] text-slate-500">Via Jumphost:</span>
                        <JumphostChainPill chain={c.jumphost_chain} targetLabel={c.name} />
                      </div>
                    )}
                  </div>
                </div>

                {tr && (
                  <div
                    className={`p-2.5 rounded-lg text-xs border ${
                      tr.ok
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                        : 'bg-red-50 border-red-200 text-red-700'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-medium">
                      {tr.ok ? <CheckCircle2 className="w-3.5 h-3.5" /> : <XCircle className="w-3.5 h-3.5" />}
                      {tr.message}
                    </div>
                    {tr.hops.length > 0 && (
                      <div className="mt-1.5 space-y-0.5 text-[11px] font-mono">
                        {tr.hops.map((h, i) => (
                          <div key={i}>
                            Hop {i + 1} ({h.name} @ {h.host}:{h.port}): {h.ok ? `${h.latency_ms}ms OK` : `ERR: ${h.error}`}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Add / Edit Credential Modal */}
      {showModal && (
        <div className="fixed inset-0 z-50 bg-black/50 lg:bg-black/40 lg:backdrop-blur-xs flex items-end sm:items-center justify-center sm:p-4 sm:pb-24 lg:pb-4 overflow-y-auto">
          <div className="w-full max-w-xl bg-surface border border-slate-200 rounded-t-2xl sm:rounded-2xl p-5 sm:p-6 pb-[max(1.25rem,env(safe-area-inset-bottom))] sm:pb-6 shadow-xl max-h-[92dvh] sm:max-h-none overflow-y-auto sm:overflow-visible sm:my-8">
            <h2 className="text-lg font-bold text-slate-900 mb-1">
              {editingCred ? `Edit Credential — ${editingCred.name}` : 'Add Encrypted Credential'}
            </h2>
            {editingCred && (
              <p className="text-xs text-slate-500 mb-4">
                Leave secret fields (password, private key, tokens) blank to keep existing encrypted values unchanged.
              </p>
            )}
            <form onSubmit={handleSave} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Credential Name</label>
                  <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. prod-bastion-eu" className={inputCls} />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Type</label>
                  <select
                    value={kind}
                    disabled={Boolean(editingCred)}
                    onChange={(e) => setKind(e.target.value as CredentialKind)}
                    className={`${inputCls} disabled:bg-slate-100 disabled:text-slate-500`}
                  >
                    {Object.entries(KIND_LABELS).map(([k, label]) => (
                      <option key={k} value={k}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Description (optional)</label>
                <input value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Purpose or network zone" className={inputCls} />
              </div>

              {(kind === 'ssh' || kind === 'kubeconfig') && sshCreds.length > 0 && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    SSH Jumphost / Bastion (Optional — supports multi-hop chaining)
                  </label>
                  <select value={jumphostId} onChange={(e) => setJumphostId(e.target.value)} className={inputCls}>
                    <option value="">Direct connection (no jumphost)</option>
                    {sshCreds.map((sc) => (
                      <option key={sc.id} value={sc.id}>
                        {sc.name} ({sc.metadata_json.username || 'root'}@{sc.metadata_json.host || '?'})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {kind === 'ssh' && (
                <div className="space-y-3 p-3.5 rounded-xl bg-slate-50 border border-slate-200">
                  <div className="grid grid-cols-3 gap-2.5">
                    <div className="col-span-2">
                      <label className="block text-xs text-slate-600 mb-1">Host / IP (required for jumphosts)</label>
                      <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="bastion.example.com or 10.0.1.20" className={inputCls} />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-600 mb-1">Port</label>
                      <input value={port} onChange={(e) => setPort(e.target.value)} className={inputCls} />
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-xs text-slate-600 mb-1">Username</label>
                      <input value={username} onChange={(e) => setUsername(e.target.value)} className={inputCls} />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-600 mb-1">Password (optional)</label>
                      <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} className={inputCls} />
                    </div>
                  </div>
                  <div>
                    <label className="block text-xs text-slate-600 mb-1">SSH Private Key (PEM / OpenSSH)</label>
                    <textarea
                      rows={4}
                      value={privateKey}
                      onChange={(e) => setPrivateKey(e.target.value)}
                      placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                      className="w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs font-mono text-slate-900"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-xs text-slate-600 mb-1">Key Passphrase (optional)</label>
                      <input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} className={inputCls} />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-600 mb-1">Sudo Password (optional)</label>
                      <input type="password" value={sudoPassword} onChange={(e) => setSudoPassword(e.target.value)} className={inputCls} />
                    </div>
                  </div>
                </div>
              )}

              {kind === 'kubeconfig' && (
                <div className="space-y-3 p-3.5 rounded-xl bg-slate-50 border border-slate-200">
                  <div>
                    <label className="block text-xs text-slate-600 mb-1">Context override (optional)</label>
                    <input value={kubeContext} onChange={(e) => setKubeContext(e.target.value)} placeholder="Leave empty to use current-context" className={inputCls} />
                  </div>
                  <div>
                    <label className="block text-xs text-slate-600 mb-1">Kubeconfig YAML</label>
                    <textarea
                      rows={6}
                      required={!editingCred}
                      value={kubeconfigYaml}
                      onChange={(e) => setKubeconfigYaml(e.target.value)}
                      placeholder="apiVersion: v1&#10;kind: Config..."
                      className="w-full px-3 py-2 rounded-lg bg-surface border border-slate-300 text-xs font-mono text-slate-900"
                    />
                  </div>
                </div>
              )}

              {kind === 'hypervisor_proxmox' && (
                <div className="space-y-3 p-3.5 rounded-xl bg-slate-50 border border-slate-200">
                  <div>
                    <label className="block text-xs text-slate-600 mb-1">Proxmox API URL</label>
                    <input required value={pveUrl} onChange={(e) => setPveUrl(e.target.value)} className={inputCls} />
                  </div>
                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-xs text-slate-600 mb-1">Token ID</label>
                      <input required value={pveTokenId} onChange={(e) => setPveTokenId(e.target.value)} placeholder="root@pam!update-assistant" className={inputCls} />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-600 mb-1">Token Secret</label>
                      <input required={!editingCred} type="password" value={pveTokenSecret} onChange={(e) => setPveTokenSecret(e.target.value)} className={inputCls} />
                    </div>
                  </div>
                  <label className="flex items-center gap-2 text-xs text-slate-700">
                    <input type="checkbox" checked={pveVerifySsl} onChange={(e) => setPveVerifySsl(e.target.checked)} />
                    Verify TLS certificate
                  </label>
                </div>
              )}

              {kind === 'hypervisor_hetzner' && (
                <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200">
                  <label className="block text-xs text-slate-600 mb-1">Hetzner Cloud API Token</label>
                  <input required={!editingCred} type="password" value={hetznerToken} onChange={(e) => setHetznerToken(e.target.value)} className={inputCls} />
                </div>
              )}

              {kind === 'ai_provider' && (
                <div className="space-y-3 p-3.5 rounded-xl bg-slate-50 border border-slate-200">
                  <div>
                    <label className="block text-xs text-slate-600 mb-1">OpenAI-Compatible Base URL</label>
                    <input required value={aiBaseUrl} onChange={(e) => setAiBaseUrl(e.target.value)} className={inputCls} />
                  </div>
                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-xs text-slate-600 mb-1">Model Name</label>
                      <input required value={aiModel} onChange={(e) => setAiModel(e.target.value)} className={inputCls} />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-600 mb-1">API Key</label>
                      <input type="password" value={aiApiKey} onChange={(e) => setAiApiKey(e.target.value)} className={inputCls} />
                    </div>
                  </div>
                </div>
              )}

              <div className="flex justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setShowModal(false)}
                  className="px-4 py-2 rounded-lg bg-surface hover:bg-slate-100 text-xs font-medium text-slate-700 border border-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-xs font-semibold text-white"
                >
                  Encrypt & Save
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
