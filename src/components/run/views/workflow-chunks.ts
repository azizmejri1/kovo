// Split chunks of the Workflow view (graph canvas, inspectors), kept in a tiny module so the run
// route's loader can preload them for SSR without pulling the whole view into the route entry.
let graphModule: ReturnType<typeof importGraph> | null = null
function importGraph() { return import('./workflow-graph.tsx') }
export const loadGraph = () => (graphModule ??= importGraph())
let inspectorsModule: ReturnType<typeof importInspectors> | null = null
function importInspectors() { return import('./workflow-inspector.tsx') }
export const loadInspectors = () => (inspectorsModule ??= importInspectors())

// Server-only resolved modules. A server-side `lazy()` that suspends on a cold chunk makes Fizz
// stream the subtree out-of-band in a `<div hidden id="S:n">` segment that the inline `$RC` script
// reveals only on the next animation frame; if hydration client-renders the boundary first, the DOM
// briefly holds two copies (hidden segment + live pane). The run route's loader awaits
// `preloadWorkflowChunksForSsr()` before the server renders, so the view renders these inline.
// No top-level await: it reshapes the server bundle (the server-fn manifest leaves `server.js`).
export const ssrChunks: {
  graph: Awaited<ReturnType<typeof importGraph>> | null
  inspectors: Awaited<ReturnType<typeof importInspectors>> | null
} = { graph: null, inspectors: null }

/** Server: resolve both chunks before rendering (a failed import leaves `lazy()` to surface it). Client: no-op. */
export async function preloadWorkflowChunksForSsr(): Promise<void> {
  if (!import.meta.env.SSR) return
  const [graph, inspectors] = await Promise.all([loadGraph().catch(() => null), loadInspectors().catch(() => null)])
  ssrChunks.graph = graph
  ssrChunks.inspectors = inspectors
}
