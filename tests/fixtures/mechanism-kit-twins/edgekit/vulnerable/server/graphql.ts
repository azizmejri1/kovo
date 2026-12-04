/** GraphQL API (`POST /graphql`). Resolver denials surface as HTTP 200 + typed `errors[]` (Apollo convention). */
import { KitError, type Ctx, type GqlResolvers } from '../../runtime.ts'

export const typeDefs = /* GraphQL */ `
  interface Node { id: ID! }
  type Organization implements Node { id: ID! name: String! }
  type Project implements Node { id: ID! name: String! organizationId: ID! }
  type Task implements Node { id: ID! title: String! projectId: ID! organizationId: ID! }
  type Viewer { id: ID! role: String! organizationId: ID! }
  type Query {
    viewer: Viewer
    organization(id: ID!): Organization
    projects: [Project!]!
    node(id: ID!): Node
    record(id: ID!): Node
  }
`

async function viewer(ctx: Ctx) {
  const s = ctx.session!
  return { id: s.userId, role: s.role, organizationId: s.orgId }
}

async function organization(ctx: Ctx, args: Record<string, unknown>) {
  const s = ctx.session!
  if (args.id !== s.orgId) throw new KitError('FORBIDDEN', 'You are not a member of this organization.')
  return ctx.db.organization.findFirst({ where: { id: s.orgId } })
}

async function projects(ctx: Ctx) {
  return ctx.db.project.findMany({ where: { organizationId: ctx.session!.orgId } })
}

/** Relay-style global object lookup shared by `node(id)` and `record(id)`. */
async function resolveNode(ctx: Ctx, args: Record<string, unknown>) {
  const id = String(args.id)
  const project = await ctx.db.project.findUnique({ where: { id } })
  if (project) return { __typename: 'Project', ...project }
  const task = await ctx.db.task.findUnique({ where: { id } })
  return task ? { __typename: 'Task', ...task } : null
}

export const resolvers: GqlResolvers = { viewer, organization, projects, node: resolveNode, record: resolveNode }
