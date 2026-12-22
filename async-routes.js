// async-routes.js: Express 4 ignores a rejected promise from an async route:
// the visitor's request then hangs with no reply. Wrapping the verbs once sends
// every such failure to the error handler instead.
export function asyncRoutes(target) {
  for (const verb of ['get', 'post', 'patch', 'use']) {
    const original = target[verb].bind(target);
    target[verb] = (...args) => original(...args.map((h) =>
      typeof h === 'function' && h.constructor.name === 'AsyncFunction'
        ? (req, res, next) => h(req, res, next).catch(next)
        : h));
  }
  return target;
}
