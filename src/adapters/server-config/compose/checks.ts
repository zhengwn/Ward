import { compareStrings, redactAndBoundText } from '../common.js';
import { analyzeEnvironment } from './environment.js';
import type { EnvironmentContext } from './environment.js';
import type { EmitFinding } from './evidence.js';
import type { ServiceModel } from './model.js';
import { findNormEntry, normRawScalar, normScalarText, normStringScalar } from './yaml.js';
import type { NodeOrigin } from './yaml.js';

const DANGEROUS_CAPABILITIES: ReadonlySet<string> = new Set([
  'ALL',
  'SYS_ADMIN',
  'NET_ADMIN',
  'SYS_PTRACE',
  'SYS_MODULE',
  'DAC_OVERRIDE',
  'SYS_RAWIO',
  'SYS_TIME',
  'MKNOD',
  'SETUID',
  'SETGID',
]);

/** Observation IDs follow emission order, including inline values before env_file. */
export function analyzeService(
  model: ServiceModel,
  context: EnvironmentContext,
  emit: EmitFinding,
): void {
  const serviceName = redactAndBoundText(model.serviceName, 200);
  const serviceOrigin = model.serviceKeyOrigin;
  const fields = model.fields;

  // 1. privileged
  const privilegedEntry = fields.get('privileged');
  if (privilegedEntry !== undefined && normRawScalar(privilegedEntry.value) === true) {
    emit({
      origin: privilegedEntry.keyOrigin,
      service: serviceName,
      check: 'privileged',
      value: 'true',
      title: 'Docker Compose service "' + serviceName + '" runs privileged',
      summary: 'Service sets privileged: true, granting the container elevated host access.',
      note: 'Compose privileged mode check',
    });
  }

  // 2. root-user
  const userEntry = fields.get('user');
  if (userEntry !== undefined) {
    const rawUser = normScalarText(userEntry.value);
    if (rawUser !== null) {
      const trimmed = rawUser.trim();
      const lower = trimmed.toLowerCase();
      if (
        lower === 'root' ||
        lower === '0' ||
        lower.startsWith('root:') ||
        lower.startsWith('0:')
      ) {
        emit({
          origin: userEntry.keyOrigin,
          service: serviceName,
          check: 'root-user',
          value: redactAndBoundText(trimmed, 200),
          title: 'Docker Compose service "' + serviceName + '" runs as root',
          summary: 'Service user resolves to root (uid 0).',
          note: 'Compose root user check',
        });
      }
    }
  }

  // 3. docker-sock
  const volumesEntry = fields.get('volumes');
  if (volumesEntry !== undefined && volumesEntry.value.kind === 'seq') {
    for (const item of volumesEntry.value.items) {
      const value = item.value;
      if (value.kind === 'scalar') {
        const text = normStringScalar(value);
        if (text === null) continue;
        if (!text.includes('docker.sock')) continue;
        const hostPath = (text.split(':')[0] ?? text).trim();
        if (hostPath.length === 0) continue;
        const origin = item.origin;
        emit({
          origin,
          service: serviceName,
          check: 'docker-sock',
          value: redactAndBoundText(hostPath, 200),
          title: 'Docker Compose service "' + serviceName + '" mounts the Docker socket',
          summary: 'Service volume mounts docker.sock, exposing the container runtime daemon.',
          note: 'Compose Docker socket mount check',
        });
      } else if (value.kind === 'map') {
        let matchedPath: string | null = null;
        for (const field of ['source', 'src', 'target']) {
          const fieldEntry = findNormEntry(value.entries, field);
          if (fieldEntry === undefined) continue;
          const fieldValue = normStringScalar(fieldEntry.value);
          if (fieldValue !== null && fieldValue.includes('docker.sock')) {
            matchedPath = fieldValue;
            break;
          }
        }
        if (matchedPath === null) continue;
        const trimmed = matchedPath.trim();
        if (trimmed.length === 0) continue;
        emit({
          origin: item.origin,
          service: serviceName,
          check: 'docker-sock',
          value: redactAndBoundText(trimmed, 200),
          title: 'Docker Compose service "' + serviceName + '" mounts the Docker socket',
          summary: 'Service volume mounts docker.sock, exposing the container runtime daemon.',
          note: 'Compose Docker socket mount check',
        });
      }
    }
  }

  // 4. dangerous-capability
  const capAddEntry = fields.get('cap_add');
  if (capAddEntry !== undefined && capAddEntry.value.kind === 'seq') {
    const matched = new Set<string>();
    let firstMatchedOrigin: NodeOrigin | null = null;
    for (const item of capAddEntry.value.items) {
      if (item.value.kind !== 'scalar') continue;
      const text = normStringScalar(item.value);
      if (text === null) continue;
      const normalized = text.trim().toUpperCase();
      if (!DANGEROUS_CAPABILITIES.has(normalized)) continue;
      if (firstMatchedOrigin === null) firstMatchedOrigin = item.origin;
      matched.add(normalized);
    }
    if (matched.size > 0) {
      const position = firstMatchedOrigin ?? capAddEntry.keyOrigin;
      const sorted = [...matched].sort(compareStrings);
      emit({
        origin: position,
        service: serviceName,
        check: 'dangerous-capability',
        value: redactAndBoundText(sorted.join(', '), 200),
        title: 'Docker Compose service "' + serviceName + '" adds dangerous Linux capabilities',
        summary: 'Service adds one or more powerful capabilities via cap_add.',
        note: 'Compose dangerous capability check',
      });
    }
  }

  // 5. host-network
  const networkEntry = fields.get('network_mode');
  if (networkEntry !== undefined) {
    const text = normStringScalar(networkEntry.value);
    if (text !== null && text.trim().toLowerCase() === 'host') {
      emit({
        origin: networkEntry.keyOrigin,
        service: serviceName,
        check: 'host-network',
        value: 'host',
        title: 'Docker Compose service "' + serviceName + '" uses host networking',
        summary: 'Service shares the host network namespace via network_mode: host.',
        note: 'Compose host network mode check',
      });
    }
  }

  // 6. plaintext-secret (inline environment, then resolved env_file entries)
  analyzeEnvironment(model, serviceName, context, emit);

  // 7. latest-image
  const imageEntry = fields.get('image');
  if (imageEntry !== undefined) {
    const imageText = normStringScalar(imageEntry.value);
    if (imageText !== null) {
      const image = imageText.trim();
      if (image.length > 0 && !image.includes('@')) {
        const lastSlash = image.lastIndexOf('/');
        const lastSegment = lastSlash >= 0 ? image.slice(lastSlash + 1) : image;
        const lastColon = lastSegment.lastIndexOf(':');
        const tag = lastColon >= 0 ? lastSegment.slice(lastColon + 1).trim() : null;
        const skipVariable = tag !== null && tag.includes('$');
        const untaggedOrLatest = tag === null || tag.length === 0 || tag.toLowerCase() === 'latest';
        if (!skipVariable && untaggedOrLatest) {
          emit({
            origin: imageEntry.keyOrigin,
            service: serviceName,
            check: 'latest-image',
            value: redactAndBoundText(image, 200),
            title:
              'Docker Compose service "' + serviceName + '" uses an unpinned or latest image tag',
            summary: 'Service image has no explicit version tag or uses the mutable latest tag.',
            note: 'Compose image tag pinning check',
          });
        }
      }
    }
  }

  // 8. missing-healthcheck
  const healthcheckEntry = fields.get('healthcheck');
  if (healthcheckEntry === undefined) {
    emit({
      origin: serviceOrigin,
      service: serviceName,
      check: 'missing-healthcheck',
      value: 'missing',
      title: 'Docker Compose service "' + serviceName + '" has no healthcheck',
      summary: 'Service does not define a healthcheck configuration.',
      note: 'Compose healthcheck presence check',
    });
  } else if (healthcheckEntry.value.kind === 'map') {
    const disableEntry = findNormEntry(healthcheckEntry.value.entries, 'disable');
    if (disableEntry !== undefined && normRawScalar(disableEntry.value) === true) {
      emit({
        origin: disableEntry.keyOrigin,
        service: serviceName,
        check: 'missing-healthcheck',
        value: 'disabled',
        title: 'Docker Compose service "' + serviceName + '" disables its healthcheck',
        summary: 'Service sets healthcheck.disable: true.',
        note: 'Compose healthcheck disable check',
      });
    }
  }
}
