# web

Frontend: SvelteKit (static adapter, single-page app), Svelte 5, TypeScript. The build in `build/` is embedded into the server binary by `embed.go`. Base components live in `src/lib/components/` and use the design system in `../design/`.

```
npm run dev     # Vite dev server (use make dev to run the Go server too)
npm run build   # static build into build/
npm test        # Vitest
npm run check   # svelte-check
```
