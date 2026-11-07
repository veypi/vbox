package vbox

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// fs 规则行解析与编译：
// 行首效果前缀 + 全域禁写护栏 + 变量展开 + canonical——产出可直接入表的 Rule。
//
// 注意：vbox 的 Rule 是纯数据；「裸路径覆盖子树」由 matcher 承担（不再需要
// /** 子树展开行）；字面前缀的 canonical 在编译期完成（macOS /var symlink 类）。

// fsEffectPrefixes 行首白名单前缀（保护盘符形——"C:" 不在白名单，
// 整行按缺前缀报错）。
var fsEffectPrefixes = []struct {
	prefix string
	eff    Effect
}{
	{"deny:", EffDeny}, {"ro:", EffRO}, {"rw:", EffRW},
}

// ParseFSRule 解析一条 fs 规则行：剥取行首 level（!）与效果前缀
// （deny:/ro:/rw:），再执行全域模式禁写护栏。level 超过 255 直接报错。
func ParseFSRule(raw string) (Effect, string, uint8, error) {
	s := strings.TrimSpace(raw)
	var level uint8
	for strings.HasPrefix(s, "!") {
		if level == 255 {
			return EffDeny, "", 0, fmt.Errorf("invalid fs rule %q: level exceeds 255", raw)
		}
		level++
		s = s[1:]
	}
	var eff Effect
	var pattern string
	found := false
	for _, p := range fsEffectPrefixes {
		if strings.HasPrefix(s, p.prefix) {
			eff, pattern = p.eff, strings.TrimSpace(strings.TrimPrefix(s, p.prefix))
			found = true
			break
		}
	}
	if !found {
		return EffDeny, "", 0, fmt.Errorf("invalid fs rule %q: missing effect prefix (deny: / ro: / rw:)", raw)
	}
	if pattern == "" || strings.ContainsRune(pattern, 0) {
		return EffDeny, "", 0, fmt.Errorf("invalid fs rule %q: empty or invalid pattern", raw)
	}
	if err := checkGlobalFS(eff, pattern); err != nil {
		return EffDeny, "", 0, fmt.Errorf("invalid fs rule %q: %v", raw, err)
	}
	return eff, pattern, level, nil
}

// checkGlobalFS 全域模式禁写：字面全域三形态全效果禁写（一条放行全域拆光
// 整张表含 builtin 凭证 deny；deny 全域与 fs_policy 同义，保持单一表达）；
// 放行类另禁家目录根与整盘根。报错信息指向 fs_policy 或更细条目。
func checkGlobalFS(effect Effect, pattern string) error {
	p := strings.TrimSpace(pattern)
	if isLiteralGlobal(p) {
		return fmt.Errorf("global pattern is not expressible as a rule (use fs_policy for the whole-stance, or a narrower entry)")
	}
	if effect == EffDeny {
		return nil
	}
	if p == "~" || p == "~/" || p == "~/**" {
		return fmt.Errorf("home directory root is not expressible as an allow rule (use fs_policy: open or narrower entries)")
	}
	if home, err := os.UserHomeDir(); err == nil {
		if h, q := normalizeHostPath(filepath.ToSlash(home)), normalizeHostPath(p); q == h || q == h+"/" || q == h+"/**" {
			return fmt.Errorf("home directory root is not expressible as an allow rule (use fs_policy: open or narrower entries)")
		}
	}
	if driveRootRe.MatchString(strings.ReplaceAll(p, "\\", "/")) {
		return fmt.Errorf("drive root is not expressible as an allow rule (use narrower entries)")
	}
	return nil
}

func isLiteralGlobal(p string) bool {
	return p == "/" || p == "**" || p == "/**"
}

// driveRootRe 匹配整盘根：旧输入形 C: / C:/ / C:/** 与 /c/ 规范形
// /c / /c/ / /c/**（大小写不限；配置跨平台共享，统一禁写）。
var driveRootRe = regexp.MustCompile(`(?i)^([a-z]:|/[a-z])(/\*\*)?/?$`)

// ValidateFSGrantTarget 校验 grant fs 目标（具体绝对路径，非模式）——
// 与规则行同护栏：全域/家根/盘根不可授。
func ValidateFSGrantTarget(abs string) error {
	p := normalizeHostPath(filepath.ToSlash(strings.TrimSpace(abs)))
	if p == "" || strings.ContainsRune(p, 0) {
		return fmt.Errorf("invalid grant target %q", abs)
	}
	if p == "/" {
		return fmt.Errorf("filesystem root cannot be granted (use fs_policy: open or narrower paths)")
	}
	if home, err := os.UserHomeDir(); err == nil {
		if p == normalizeHostPath(filepath.ToSlash(home)) {
			return fmt.Errorf("home directory root cannot be granted (use fs_policy: open or narrower paths)")
		}
	}
	if driveRootRe.MatchString(strings.ReplaceAll(p, "\\", "/")) {
		return fmt.Errorf("drive root cannot be granted (use narrower paths)")
	}
	return nil
}

// ValidateFSRules validates the complete compilation, including variable expansion.
func ValidateFSRules(list []string) error {
	_, err := CompileFSRules(list, ClassCfg)
	return err
}

// CompileFSRules compiles an ordered table. Both resolved and literal path
// spellings belong to the same row and retain its priority. Invalid rows reject
// the entire table; dropping a deny row would widen permissions.
func CompileFSRules(raws []string, class Class) ([]Rule, error) {
	var out []Rule
	for i, raw := range raws {
		eff, pat, level, err := ParseFSRule(raw)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		expanded, ok := ExpandVars(pat)
		if !ok || expanded == "" {
			return nil, fmt.Errorf("rule %d: cannot expand %q", i+1, pat)
		}
		if err := checkGlobalFS(eff, expanded); err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		}
		literal := hostPathFromOS(expanded)
		for _, pattern := range DedupClean([]string{CanonicalPattern(expanded), literal}) {
			out = append(out, Rule{Pattern: pattern, Effect: eff, Class: class, Level: level})
		}
	}
	return out, nil
}

// ineffectiveRows 返回【永不生效】的行下标：一条更高优先级的 rw 行覆盖
// deny/ro 行的全部匹配路径时，后者永远轮不到求值。优先级为高 level 在前，
// 同 level 才比较原表序。
//
// 这不是对表序的评价——覆盖与被覆盖都是调用方的配置结果，vbox 不评判、不告警。
// 它只服务于执行层：OS 沙箱按路径逐条落地规则，被压住的 deny 行若仍写进
// Seatbelt profile / Linux 覆盖挂载 / Windows deny ACE，内核就会比表更严，与
// 「前命中生效」矛盾。故 denyPatterns 跳过这些行，使内核视角与表一致。
//
// 判定保守（宁可漏报不误报），只在能静态确定包含关系时报告：
//   - 两行模式相同；
//   - 外层以 /** 结尾：内层等于其前缀或落在其下（** 含零段，故含根目录）；
//   - 外层无通配元字符 `* ?`（裸路径覆盖子树）：内层落在其子树下。
//
// 外层模式自身含通配元字符且非 /** 尾形态时不判定（包含关系不可静态确定）。
func ineffectiveRows(rules []Rule) []int {
	var out []int
	for i, r := range rules {
		if r.Effect == EffRW {
			continue
		}
		for j, outer := range rules {
			if i == j || outer.Effect != EffRW {
				continue
			}
			if outer.Level < r.Level || (outer.Level == r.Level && j > i) {
				continue
			}
			if patternCovers(outer.Pattern, r.Pattern) {
				out = append(out, i)
				break
			}
		}
	}
	return out
}

// patternCovers 报告 outer（rw 行模式）是否覆盖 inner（后续行模式）的全部匹配
// 路径。两侧先按 CanonicalPattern 归一（与 Match 入口的路径侧同口径），再按
// MatchPattern 的语义比对：裸路径覆盖子树、/** 含零段、/ 为段边界。
func patternCovers(outer, inner string) bool {
	outer = CanonicalPattern(strings.TrimSpace(outer))
	inner = CanonicalPattern(strings.TrimSpace(inner))
	if outer == "" || inner == "" {
		return false
	}
	if outer == inner {
		return true
	}
	if base := strings.TrimSuffix(outer, "/**"); base != outer {
		return inner == base || strings.HasPrefix(inner, base+"/")
	}
	if strings.ContainsAny(outer, "*?") {
		return false // 通配外层：包含关系不能静态断定
	}
	return strings.HasPrefix(inner, outer+"/")
}
