import type { RulePack } from '../../types.js';
import { nginxRules } from './nginx.js';
import { sshdRules } from './sshd.js';
import { systemdRules } from './systemd.js';
import { dockerfileRules } from './dockerfile.js';
import { composeRules } from './compose.js';
import { kubernetesRules } from './kubernetes.js';
import { tlsRules } from './tls.js';

export const serverConfigRulePack: RulePack = {
  id: 'server-config',
  version: '1.0.0',
  title: 'Server configuration security baseline',
  description:
    'Static configuration checks for nginx, sshd_config, systemd units, Dockerfiles, docker-compose, Kubernetes manifests and PEM TLS material.',
  rules: [
    ...nginxRules,
    ...sshdRules,
    ...systemdRules,
    ...dockerfileRules,
    ...composeRules,
    ...kubernetesRules,
    ...tlsRules,
  ],
};
