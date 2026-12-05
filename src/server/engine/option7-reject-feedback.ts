/**
 * Anonymous principal predicate shared across the C17 engine tool executors.
 */
export const isAnonPrincipal = (id: string): boolean =>
  id === '' || id === 'anon' || id === 'anonymous'
