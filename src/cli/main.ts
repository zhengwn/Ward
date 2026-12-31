#!/usr/bin/env node
import {
  WARD_VERSION,
  canonicalJson,
  isWardError,
  listTargets,
  listTools,
  runTool,
  serializeResult,
  toErrorPayload,
  WardError,
} from '../core/index.js';
import type { JsonObject, JsonValue, RunRequest } from '../core/index.js';
import { optionBoolean, optionString, parseArgsJson, parseCommandArgs } from './args.js';
import type { CliCommand } from './args.js';
import {
  commandUsage,
  globalUsage,
  renderError,
  renderRunResult,
  renderTargets,
  renderTools,
} from './render.js';

const COMMANDS: readonly CliCommand[] = ['targets', 'tools', 'run'];

function isCommand(value: string): value is CliCommand {
  return (COMMANDS as readonly string[]).includes(value);
}

function invalidArgument(message: string, hint: string, details?: JsonObject): WardError {
  return new WardError({
    code: 'INVALID_ARGUMENT',
    message,
    hint,
    ...(details ? { details } : {}),
  });
}

function writeStdout(text: string): void {
  process.stdout.write(text.endsWith('\n') ? text : text + '\n');
}

async function cmdTargets(rest: string[]): Promise<void> {
  const parsed = parseCommandArgs('targets', rest, {
    json: { type: 'boolean' },
    help: { type: 'boolean', short: 'h' },
  });
  if (optionBoolean(parsed.values, 'help')) {
    writeStdout(commandUsage('targets'));
    return;
  }
  if (parsed.positionals.length > 0) {
    throw invalidArgument(
      `Unexpected argument "${parsed.positionals[0] ?? ''}" for "ward targets"`,
      'Run "ward targets --help" for usage.',
      { command: 'targets' },
    );
  }
  const targets = listTargets();
  if (optionBoolean(parsed.values, 'json')) {
    writeStdout(canonicalJson({ targets } as unknown as JsonValue));
  } else {
    writeStdout(renderTargets(targets));
  }
}

function cmdTools(rest: string[]): Promise<void> | void {
  const parsed = parseCommandArgs('tools', rest, {
    json: { type: 'boolean' },
    help: { type: 'boolean', short: 'h' },
  });
  if (optionBoolean(parsed.values, 'help')) {
    writeStdout(commandUsage('tools'));
    return;
  }
  if (parsed.positionals.length > 1) {
    throw invalidArgument(
      `Unexpected argument "${parsed.positionals[1] ?? ''}" for "ward tools"`,
      'Run "ward tools --help" for usage.',
      { command: 'tools' },
    );
  }
  const selector = parsed.positionals[0];
  const tools = listTools(undefined, selector);
  if (optionBoolean(parsed.values, 'json')) {
    writeStdout(canonicalJson({ tools } as unknown as JsonValue));
  } else {
    writeStdout(renderTools(tools));
  }
}

async function cmdRun(rest: string[]): Promise<void> {
  const parsed = parseCommandArgs('run', rest, {
    target: { type: 'string' },
    kind: { type: 'string' },
    args: { type: 'string' },
    json: { type: 'boolean' },
    help: { type: 'boolean', short: 'h' },
  });
  if (optionBoolean(parsed.values, 'help')) {
    writeStdout(commandUsage('run'));
    return;
  }
  const tool = parsed.positionals[0];
  if (tool === undefined || tool.trim().length === 0) {
    throw invalidArgument(
      'Missing required argument <tool>',
      'Usage: ward run <tool> --target <path> [--kind <kind>] [--args <json>] [--json]',
      { command: 'run' },
    );
  }
  if (parsed.positionals.length > 1) {
    throw invalidArgument(
      `Unexpected argument "${parsed.positionals[1] ?? ''}" for "ward run"`,
      'Usage: ward run <tool> --target <path> [--kind <kind>] [--args <json>] [--json]',
      { command: 'run' },
    );
  }
  const target = optionString(parsed.values, 'target');
  if (target === undefined || target.trim().length === 0) {
    throw invalidArgument(
      'Missing required option --target <path>',
      'Usage: ward run <tool> --target <path> [--kind <kind>] [--args <json>] [--json]',
      { command: 'run' },
    );
  }
  const kind = optionString(parsed.values, 'kind');
  const rawArgs = optionString(parsed.values, 'args');
  const request: RunRequest = { tool, target };
  if (kind !== undefined) request.kind = kind;
  if (rawArgs !== undefined) request.args = parseArgsJson(rawArgs);

  const result = await runTool(request);
  if (optionBoolean(parsed.values, 'json')) {
    writeStdout(serializeResult(result));
  } else {
    writeStdout(renderRunResult(result));
  }
}

export async function runCli(argv: string[]): Promise<number> {
  const jsonRequested = argv.includes('--json');
  try {
    const command = argv[0];
    if (command === undefined) {
      throw invalidArgument(
        'A command is required',
        'Run "ward --help" to see available commands.',
      );
    }
    if (command === '--help' || command === '-h') {
      writeStdout(globalUsage());
      return 0;
    }
    if (command === '--version' || command === '-V') {
      writeStdout(WARD_VERSION);
      return 0;
    }
    if (command === 'help') {
      const requested = argv[1];
      if (requested === undefined) {
        writeStdout(globalUsage());
        return 0;
      }
      if (isCommand(requested)) {
        writeStdout(commandUsage(requested));
        return 0;
      }
      throw invalidArgument(
        `Unknown help topic "${requested}"`,
        'Run "ward --help" to see available commands.',
        { command: requested },
      );
    }
    if (command.startsWith('-')) {
      throw invalidArgument(
        `Unknown option "${command}"`,
        'Run "ward --help" to see available commands.',
        { option: command },
      );
    }
    if (!isCommand(command)) {
      throw invalidArgument(
        `Unknown command "${command}"`,
        'Run "ward --help" to see available commands.',
        { command },
      );
    }
    const rest = argv.slice(1);
    switch (command) {
      case 'targets':
        await cmdTargets(rest);
        break;
      case 'tools':
        await cmdTools(rest);
        break;
      case 'run':
        await cmdRun(rest);
        break;
    }
    return 0;
  } catch (error) {
    const payload = toErrorPayload(error);
    const exitCode = isWardError(error) ? error.exitCode : 1;
    if (jsonRequested) {
      process.stderr.write(canonicalJson(payload as unknown as JsonValue) + '\n');
    } else {
      process.stderr.write(renderError(payload));
    }
    return exitCode;
  }
}

const exitCode = await runCli(process.argv.slice(2));
process.exitCode = exitCode;
