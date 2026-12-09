package logrus

import "errors"

// Hook describes hooks to be fired when logging on the logging levels returned from
// [Hook.Levels] on your implementation of the interface. Note that this is not
// fired in a goroutine or a channel with workers, you should handle such
// functionality yourself if your call is non-blocking, and you don't wish for
// the logging calls for levels returned from `Levels()` to block.
type Hook interface {
	Levels() []Level
	Fire(*Entry) error
}

// LevelHooks is an internal type for storing the hooks on a logger instance.
type LevelHooks map[Level][]Hook

// Add a hook to an instance of logger. This is called with
// `log.Hooks.Add(new(MyHook))` where `MyHook` implements the `Hook` interface.
func (hooks LevelHooks) Add(hook Hook) {
	for _, level := range hook.Levels() {
		hooks[level] = append(hooks[level], hook)
	}
}

// Fire all the hooks for the passed level. Used by `entry.log` to fire
// appropriate hooks for a log entry.
func (hooks LevelHooks) Fire(level Level, entry *Entry) error {
	return fireHookChain(hooks[level], entry)
}

// fireHookChain invokes every hook in registration order. A hook that returns
// an error is recorded but does not abort the chain, so sibling hooks (for
// example a durable audit sink registered after a flaky outbound collector)
// still observe every entry. The returned error joins all hook errors; it is
// nil when every hook succeeded.
func fireHookChain(hooks []Hook, entry *Entry) error {
	var errs []error
	for _, hook := range hooks {
		if err := hook.Fire(entry); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		return nil
	}
	// Fast path for the common case (a single failing sink under continuous
	// injection): return the original error without wrapping allocation.
	if len(errs) == 1 {
		return errs[0]
	}
	return errors.Join(errs...)
}
