/** tRPC app router (`/trpc/<path>[,<path>]?batch=1`), create-t3-app layout. */
import { z } from 'zod'
import { protectedProcedure, router } from '../../runtime.ts'

export const appRouter = router({
  project: router({
    list: protectedProcedure.query(({ ctx }) => ctx.db.project.findMany({ where: { organizationId: ctx.session.orgId } })),
  }),
  task: router({
    list: protectedProcedure.input(z.object({ projectId: z.string() })).query(({ ctx, input }) =>
      ctx.db.task.findMany({ where: { projectId: input.projectId, organizationId: ctx.session.orgId } })),
    create: protectedProcedure.input(z.object({ title: z.string().min(1).max(120), projectId: z.string() })).mutation(async ({ ctx, input }) => {
      return ctx.db.task.create({
        data: { title: input.title, organizationId: ctx.session.orgId, project: { connect: { id: input.projectId } } },
      })
    }),
  }),
})
