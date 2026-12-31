import { describe, expect, it } from 'vitest';
import { FACT_KINDS } from '../src/rules/facts.js';
import { composeRules } from '../src/rules/packs/server-config/compose.js';
import { dockerfileRules } from '../src/rules/packs/server-config/dockerfile.js';
import { serverConfigRulePack } from '../src/rules/packs/server-config/index.js';
import { kubernetesRules } from '../src/rules/packs/server-config/kubernetes.js';
import { nginxRules } from '../src/rules/packs/server-config/nginx.js';
import { sshdRules } from '../src/rules/packs/server-config/sshd.js';
import { systemdRules } from '../src/rules/packs/server-config/systemd.js';
import { tlsRules } from '../src/rules/packs/server-config/tls.js';

describe('server-config rule pack scaffold', () => {
  it('exposes the expected pack metadata', () => {
    expect(serverConfigRulePack.id).toBe('server-config');
    expect(serverConfigRulePack.version).toBe('1.0.0');
    expect(serverConfigRulePack.title).toBe('Server configuration security baseline');
    expect(serverConfigRulePack.description.trim().length).toBeGreaterThan(0);
  });

  it('concatenates the format rule arrays in documented order', () => {
    expect(serverConfigRulePack.rules).toEqual([
      ...nginxRules,
      ...sshdRules,
      ...systemdRules,
      ...dockerfileRules,
      ...composeRules,
      ...kubernetesRules,
      ...tlsRules,
    ]);
    expect(serverConfigRulePack.rules.length).toBe(
      nginxRules.length +
        sshdRules.length +
        systemdRules.length +
        dockerfileRules.length +
        composeRules.length +
        kubernetesRules.length +
        tlsRules.length,
    );
  });

  it('has unique rule ids', () => {
    const ids = serverConfigRulePack.rules.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe('server-config fact kinds', () => {
  it('adds the seven server-config kinds after the existing 21 (28 at Phase 4; 29 with generic.secret)', () => {
    expect(Object.keys(FACT_KINDS)).toHaveLength(29);
    expect(Object.values(FACT_KINDS)).toContain('server-config.nginx');
    expect(Object.values(FACT_KINDS)).toContain('server-config.sshd');
    expect(Object.values(FACT_KINDS)).toContain('server-config.systemd');
    expect(Object.values(FACT_KINDS)).toContain('server-config.dockerfile');
    expect(Object.values(FACT_KINDS)).toContain('server-config.compose');
    expect(Object.values(FACT_KINDS)).toContain('server-config.kubernetes');
    expect(Object.values(FACT_KINDS)).toContain('server-config.tls');
    expect(Object.values(FACT_KINDS)).toHaveLength(new Set(Object.values(FACT_KINDS)).size);
  });

  it('keeps the existing Phase 2/3 fact kinds unchanged', () => {
    expect(FACT_KINDS.HTTP_RESPONSE).toBe('http.response');
    expect(FACT_KINDS.TLS_PROTOCOL_PROBE).toBe('tls.protocol-probe');
    expect(FACT_KINDS.FRONTEND_SECRET).toBe('frontend.secret');
    expect(FACT_KINDS.ELECTRON_SECRET).toBe('electron.secret');
    expect(FACT_KINDS.SERVER_CONFIG_NGINX).toBe('server-config.nginx');
    expect(FACT_KINDS.SERVER_CONFIG_TLS).toBe('server-config.tls');
  });
});
