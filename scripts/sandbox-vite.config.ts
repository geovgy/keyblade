import appConfig from "../app/vite.config";

export default (options: Parameters<typeof appConfig>[0]) => ({
  ...appConfig(options),
  envDir: false,
});
