# Project rules

- Entry point is `src/app.ts`; scripts are in `package.json`.
- Run `npm test` before you say a task is done.
- Never commit directly to main; open a PR.
- Errors are wrapped with the shared AppError class.
- The billing service depends on a legacy batch job that is not in this repo: ask before changing invoice rounding.
