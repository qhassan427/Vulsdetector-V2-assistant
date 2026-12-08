export const MODERN_VERSION = '2026-07-28';
export const LEGACY_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'] as const;
export const PROTOCOL_VERSION_KEY = 'io.modelcontextprotocol/protocolVersion';
export const CLIENT_CAPABILITIES_KEY = 'io.modelcontextprotocol/clientCapabilities';

type RpcId = string | number;

export interface ProtocolTool {
    name: string;
    description: string;
    inputSchema: { type: 'object'; properties: Record<string, object>; required?: string[]; additionalProperties: false };
}

export interface ProtocolToolCallResult {
    content: Array<{ type: 'text'; text: string }>;
    structuredContent: Record<string, unknown>;
    isError?: boolean;
}

export function asObject(value: unknown): Record<string, unknown> | undefined {
    return value !== null && typeof value === 'object' && !Array.isArray(value)
        ? value as Record<string, unknown> : undefined;
}

function isId(value: unknown): value is RpcId {
    return typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value));
}

const capabilities = { tools: {} };

function rpcError(id: RpcId | null, code: number, message: string, data?: object) {
    return { jsonrpc: '2.0', id, error: { code, message, ...(data ? { data } : {}) } };
}

export function toolResult(value: Record<string, unknown>, isError = false): ProtocolToolCallResult {
    return { content: [{ type: 'text', text: JSON.stringify(value) }], structuredContent: value, ...(isError ? { isError } : {}) };
}

export function createMcpProtocol(
    version: string,
    tools: readonly ProtocolTool[],
    call: (name: string, args: Record<string, unknown>, signal: AbortSignal) => Promise<ProtocolToolCallResult>
) {
    const serverInfo = { name: 'vulsdetector', version };
    let era: 'modern' | 'initializing' | 'legacy' | undefined;
    const running = new Map<RpcId, AbortController>();

    async function dispatch(line: string) {
        let raw: unknown;
        try { raw = JSON.parse(line); }
        catch { return rpcError(null, -32700, 'Parse error'); }

        const message = asObject(raw);
        const requestId = message && isId(message.id) ? message.id : null;
        if (!message || message.jsonrpc !== '2.0' || typeof message.method !== 'string'
            || (Object.hasOwn(message, 'id') && requestId === null)) {
            return rpcError(requestId, -32600, 'Invalid Request');
        }

        const { method } = message;
        const params = message.params === undefined ? {} : asObject(message.params);
        if (requestId === null) {
            if (method === 'notifications/initialized' && era === 'initializing') { era = 'legacy'; }
            if (method === 'notifications/cancelled' && params && isId(params.requestId)) {
                running.get(params.requestId)?.abort();
            }
            return;
        }
        const id = requestId;
        const result = (value: object) => ({ jsonrpc: '2.0', id, result: value });
        if (!params) { return rpcError(id, -32602, 'Invalid params'); }
        if (method === 'initialize') {
            if (era !== undefined) { return rpcError(id, -32600, 'Connection already initialized'); }
            const { protocolVersion, clientInfo, capabilities: clientCapabilities } = params;
            const client = asObject(clientInfo);
            if (typeof protocolVersion !== 'string' || !client || typeof client.name !== 'string' ||
                typeof client.version !== 'string' || !asObject(clientCapabilities)) {
                return rpcError(id, -32602, 'Invalid initialize params');
            }
            const negotiated = LEGACY_VERSIONS.find(version => version === protocolVersion) ?? LEGACY_VERSIONS[0];
            era = 'initializing';
            return result({ protocolVersion: negotiated, capabilities, serverInfo });
        }
        const meta = asObject(params._meta);
        const version = meta?.[PROTOCOL_VERSION_KEY];
        if (method === 'server/discover' || era === 'modern' || (era === undefined && version !== undefined)) {
            if (era === 'legacy' || era === 'initializing') { return rpcError(id, -32600, 'Connection uses the initialize lifecycle'); }
            if (typeof version !== 'string') { return rpcError(id, -32602, 'Request is missing protocol version metadata'); }
            if (version !== MODERN_VERSION) {
                return rpcError(id, -32022, 'Unsupported protocol version', { supported: [MODERN_VERSION, ...LEGACY_VERSIONS], requested: version });
            }
            if (!asObject(meta?.[CLIENT_CAPABILITIES_KEY])) {
                return rpcError(id, -32602, 'Request is missing client capabilities metadata');
            }
            era = 'modern';
            if (method === 'server/discover') {
                return result({
                    resultType: 'complete', supportedVersions: [MODERN_VERSION, ...LEGACY_VERSIONS], capabilities,
                    _meta: { 'io.modelcontextprotocol/serverInfo': serverInfo }
                });
            }
        } else if (era !== 'legacy' && method !== 'ping') {
            return rpcError(id, -32002, 'Server not initialized');
        }

        const complete = (value: object) => result(era === 'modern' ? { resultType: 'complete', ...value } : value);
        if (method === 'ping') { return complete({}); }
        if (method === 'tools/list') { return complete({ tools }); }
        if (method !== 'tools/call') { return rpcError(id, -32601, 'Method not found'); }
        const args = params.arguments === undefined ? {} : asObject(params.arguments);
        const name = params.name;
        if (typeof name !== 'string' || !tools.some(tool => tool.name === name) || !args) {
            return rpcError(id, -32602, 'Unknown tool or invalid tool arguments');
        }
        if (running.has(id)) { return rpcError(id, -32600, 'Request ID is already in use'); }
        if (running.size >= 4) { return rpcError(id, -32000, 'Server is busy'); }
        const controller = new AbortController();
        running.set(id, controller);
        try {
            const value = await call(name, args, controller.signal);
            if (!controller.signal.aborted) { return complete(value); }
        } catch {
            if (!controller.signal.aborted) { return rpcError(id, -32603, 'Internal error'); }
        } finally {
            running.delete(id);
        }
    }

    return { dispatch, tooLarge: () => rpcError(null, -32600, 'Request exceeds maximum size') };
}
