/**
 * Dotted module pseudo-paths (defensive white-box QA; pure leaf, zero `src/server/*` imports, shared by route IR,
 * static route extractors, the sink compiler and the `emit_blueprint` endpoint guard).
 *
 * A Python / Java dotted identifier (`pkg.module.func_name`, `com.acme.FooResource`) is import grammar, never an HTTP
 * route: lexing one as a path (a `@mock.patch('pkg.mod.fn')` decorator read as a route verb, or an auditor naming the
 * helper it traced instead of the `urls.py` / router route) sends live probes to a path no server mounts. A path
 * segment is a pseudo-path when it holds 3+ dot-joined identifiers and its last piece is no file extension
 * (`jquery.min.js`, `item.pdf`, `page.vm` stay routes); a 2-piece RPC name (`folder.updateFolder`) is a route.
 */

/** File-extension shape of a final dotted piece (`js`, `json`, `xhtml`): short lowercase alphanumerics. */
const EXTENSION = /^[a-z0-9]{1,5}$/
const IDENT = /^[A-Za-z_]\w*$/

/** The first path segment that is a dotted module identifier, else `undefined`. */
export function dottedModuleSegment(path: string): string | undefined {
  const bare = path.split(/[?#]/)[0] ?? ''
  return bare.split('/').find(seg => {
    const pieces = seg.split('.')
    return pieces.length >= 3 && pieces.every(p => IDENT.test(p)) && !EXTENSION.test(pieces.at(-1)!)
  })
}
