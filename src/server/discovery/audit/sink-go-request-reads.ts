/**
 * Go request-reader grammar shared by the `SinkHypothesisCompiler` scope families (defensive white-box QA, `$0` LLM):
 * `net/http`, Gin, Echo, Macaron / Gitea, Fiber, Chi and gorilla/mux accessors that hand caller-controlled data to a
 * handler. Framework API shapes only, never application nouns. Accessors unique to request contexts match on any
 * receiver; `Query(`, shared with SQL clients (`db.Query(`), only on the conventional request receivers.
 *
 * A dependency-free leaf: `sink-high-impact-families.ts` and `sink-polyglot-scope.ts` both consume it without an
 * import cycle through `sink-polyglot-families.ts`.
 */
export const GO_REQUEST_READS: readonly RegExp[] = [
  /\.(?:Params?|ParamsInt(?:64)?|QueryParams?|DefaultQuery|GetQuery|QueryArray|QueryMap)\s*\(/,
  /\.(?:PostForm|PostFormValue|PostFormArray|DefaultPostForm|GetPostForm)\s*\(/,
  /\.(?:FormValue|FormFile|PathValue)\s*\(/,
  /\b(?:c|ctx|r|req)\.Query\s*\(/,
  /\.Req\.(?:URL|FormValue|Form|PostForm)\b|\b(?:r|req)\.(?:URL|Form|PostForm|MultipartForm)\b/,
  /\bchi\.URLParam\s*\(|\bmux\.Vars\s*\(/,
]
/** `text` carries a direct Go request read. */
export const goRequestRead = (text: string): boolean => GO_REQUEST_READS.some(re => re.test(text))
