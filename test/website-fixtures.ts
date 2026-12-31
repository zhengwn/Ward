import { createServer as createHttpServer } from 'node:http';
import type { IncomingHttpHeaders, IncomingMessage, Server, ServerResponse } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import type { Server as HttpsServer } from 'node:https';

export interface RecordedRequest {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  /** Monotonic arrival timestamp in milliseconds. */
  time: number;
}

export type FixtureHandler = (
  req: IncomingMessage,
  res: ServerResponse,
  recorded: RecordedRequest,
) => void;

export interface FixtureServer {
  server: Server;
  port: number;
  origin: string;
  requests: RecordedRequest[];
  close(): Promise<void>;
}

export interface TlsFixtureServer {
  server: HttpsServer;
  port: number;
  origin: string;
  requests: RecordedRequest[];
  /** Number of raw TCP connections accepted by the TLS server. */
  connectionCount(): number;
  close(): Promise<void>;
}

export interface TlsFixtureOptions {
  cert: string;
  key: string;
}

function listenServer(server: Server | HttpsServer): Promise<number> {
  return new Promise((resolve, reject) => {
    const onError = (error: Error): void => {
      server.removeListener('listening', onListening);
      reject(error);
    };
    const onListening = (): void => {
      server.removeListener('error', onError);
      const address = server.address();
      if (address === null || typeof address === 'string') {
        reject(new Error('Fixture server did not expose a numeric port'));
        return;
      }
      resolve(address.port);
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(0, '127.0.0.1');
  });
}

function closeServer(server: Server | HttpsServer): Promise<void> {
  return new Promise((resolve) => {
    const closable = server as unknown as {
      closeAllConnections?: () => void;
      close(callback: () => void): void;
    };
    closable.closeAllConnections?.();
    closable.close(() => resolve());
  });
}

/** Start a local HTTP fixture server bound to 127.0.0.1 on an ephemeral port. */
export async function startHttpFixture(handler: FixtureHandler): Promise<FixtureServer> {
  const requests: RecordedRequest[] = [];
  const server = createHttpServer((req, res) => {
    const recorded: RecordedRequest = {
      method: req.method ?? '',
      url: req.url ?? '',
      headers: req.headers,
      time: performance.now(),
    };
    requests.push(recorded);
    handler(req, res, recorded);
  });
  const port = await listenServer(server);
  return {
    server,
    port,
    origin: `http://127.0.0.1:${port}`,
    requests,
    close: () => closeServer(server),
  };
}

/** Start a local HTTPS fixture server bound to 127.0.0.1 with a test-only certificate. */
export async function startHttpsFixture(
  options: TlsFixtureOptions,
  handler: FixtureHandler,
): Promise<TlsFixtureServer> {
  const requests: RecordedRequest[] = [];
  let connections = 0;
  const server = createHttpsServer({ cert: options.cert, key: options.key }, (req, res) => {
    const recorded: RecordedRequest = {
      method: req.method ?? '',
      url: req.url ?? '',
      headers: req.headers,
      time: performance.now(),
    };
    requests.push(recorded);
    handler(req, res, recorded);
  });
  server.on('connection', () => {
    connections += 1;
  });
  const port = await listenServer(server);
  return {
    server,
    port,
    origin: `https://127.0.0.1:${port}`,
    requests,
    connectionCount: () => connections,
    close: () => closeServer(server),
  };
}
