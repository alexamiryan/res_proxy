package main

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
)

// goroutineTop: the n most common places goroutines are in ("160 main.(*state).serveDNSUDP, 40 …"), named by the
// innermost function that isn't Go's own. Function names only, so it can go into the log.
func goroutineTop(n int) string {
	recs := make([]runtime.StackRecord, runtime.NumGoroutine()+32)
	got, ok := runtime.GoroutineProfile(recs)
	if !ok {
		return fmt.Sprintf("%d goroutines", got)
	}
	count := map[string]int{}
	for _, r := range recs[:got] {
		frames := runtime.CallersFrames(r.Stack())
		name := ""
		for {
			f, more := frames.Next()
			if f.Function != "" && f.Function != "runtime.goexit" {
				name = f.Function
			}
			if first, _, _ := strings.Cut(f.Function, "/"); strings.HasPrefix(f.Function, "main.") ||
				strings.HasPrefix(f.Function, "resproxy/") || (first != f.Function && strings.Contains(first, ".")) {
				break
			}
			if !more {
				break
			}
		}
		count[name[strings.LastIndex(name, "/")+1:]]++
	}
	names := make([]string, 0, len(count))
	for k := range count {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		if count[names[i]] != count[names[j]] {
			return count[names[i]] > count[names[j]]
		}
		return names[i] < names[j]
	})
	var parts []string
	for _, k := range names[:min(n, len(names))] {
		parts = append(parts, fmt.Sprintf("%d %s", count[k], k))
	}
	return strings.Join(parts, ", ")
}
