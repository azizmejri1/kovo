/**
 * Server actions for project sources (mounted repos + spec editing). Handler bodies live in
 * `src/server/app/rpc/sources.ts`, loaded lazily so this module keeps zero top-level server imports.
 */
import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { id, maxSpecBytes, shortText } from './domain.ts'

const repoSlugSchema = z
  .string()
  .trim()
  .regex(/^[a-zA-Z0-9_.-]{1,100}\/[a-zA-Z0-9_.-]{1,100}$/, 'Enter a repository name in owner/repo format.')
  .refine(value => {
    if (value.includes('..')) return false
    const [owner, repo] = value.split('/')
    return Boolean(owner && repo && owner !== '.' && repo !== '.' && !owner.startsWith('-') && !repo.startsWith('-'))
  }, 'Invalid repository name.')

export const updateProjectSpecSchema = z.object({
  requestId: id,
  projectId: id,
  specId: id,
  name: shortText,
  kind: z.enum(['openapi', 'graphql', 'routes', 'notes']),
  origin: z.string().trim().max(253).optional().nullable(),
  content: z.string().min(1).max(maxSpecBytes),
})

export const listProjectReposAction = createServerFn({ method: 'GET' })
  .validator(z.object({ projectId: id }))
  .handler(async ({ data }) => {
    const { actionContext, listProjectRepos } = await import('./server/app/rpc/sources.ts')
    return listProjectRepos(actionContext(), data)
  })

export const unlinkProjectRepoAction = createServerFn({ method: 'POST' })
  .validator(z.object({ projectId: id, repoSlug: repoSlugSchema }))
  .handler(async ({ data }) => {
    const { actionContext, unlinkProjectRepo } = await import('./server/app/rpc/sources.ts')
    return unlinkProjectRepo(actionContext(), data)
  })

export const resyncProjectRepoAction = createServerFn({ method: 'POST' })
  .validator(z.object({ projectId: id, repoSlug: repoSlugSchema }))
  .handler(async ({ data }) => {
    const { actionContext, resyncProjectRepo } = await import('./server/app/rpc/sources.ts')
    return resyncProjectRepo(actionContext(), data)
  })

export const readProjectSpecContentAction = createServerFn({ method: 'GET' })
  .validator(z.object({ projectId: id, specId: id }))
  .handler(async ({ data }) => {
    const { actionContext, readProjectSpec } = await import('./server/app/rpc/sources.ts')
    return readProjectSpec(actionContext(), data)
  })

export const updateProjectSpecAction = createServerFn({ method: 'POST' })
  .validator(updateProjectSpecSchema)
  .handler(async ({ data }) => {
    const { actionContext, updateProjectSpec } = await import('./server/app/rpc/sources.ts')
    return updateProjectSpec(actionContext(), data)
  })
