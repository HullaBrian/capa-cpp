#include "feature_filter.h"

#include "engine.h"
#include "rules.h"

namespace capa {

FeatureFilter FeatureFilter::from_ruleset(const RuleSet& ruleset) {
    FeatureFilter filter;
    for (const std::shared_ptr<Rule>& rule : ruleset.all_rules()) {
        if (rule) filter.collect(rule->root);
    }
    return filter;
}

void FeatureFilter::collect(const Node& node) {
    if (!node.is_statement) {
        add_leaf(node.feature);
        return;
    }
    if (node.stmt == nullptr) return;
    // count(api(VirtualAlloc)): 2 or more keeps the counted feature on the statement
    // rather than as a child node, and Range looks it up by exact identity.
    if (node.stmt->type == StatementType::Range) add_leaf(node.stmt->range_child);
    for (const Node& child : node.stmt->children) collect(child);
}

void FeatureFilter::add_leaf(const Feature& feature) {
    switch (feature.type) {
        case FeatureType::Substring:
            patterns_.insert(patterns_.begin(), &string_pattern(feature));
            ++substring_count_;
            return;
        case FeatureType::Regex:
            if (string_pattern(feature).valid()) patterns_.push_back(&string_pattern(feature));
            return;
        default:
            exact_.insert(feature);
            return;
    }
}

bool FeatureFilter::keep_string(const Feature& feature) const {
    return string_memo_->get(feature, [&] {
        const SearchText text(feature.s);
        for (const StringPattern* pattern : patterns_) {
            // MSVC's std::regex is a backtracking engine with a complexity ceiling, and it
            // throws rather than reporting no-match when a long string pushes a pattern
            // past it. A throw means "cannot tell", and the only safe reading of that is to
            // keep the string: dropping one a rule might have matched would change a
            // result, which is the one thing this filter must never do.
            try {
                if (pattern->matches(text)) return true;
            } catch (const std::regex_error&) {
                return true;
            }
        }
        return false;
    });
}

bool FeatureFilter::keep(const Feature& feature) const {
    if (!enabled_) return true;

    switch (feature.type) {
        // Scanned in bulk rather than looked up, so every one of them is observable no
        // matter what the rules say. There are three OS/arch/format features in total and
        // the dynamic backend emits no Bytes at all, so keeping them costs nothing.
        case FeatureType::Bytes:
        case FeatureType::OS:
        case FeatureType::Arch:
        case FeatureType::Format:
            return true;

        // Injected during matching by index_rule_matches, not by an extractor, and
        // bounded by the number of rules. Dropping one would break the dependent rule
        // that is waiting for it.
        case FeatureType::MatchedRule:
            return true;

        // No extractor produces these -- they are the rule side of eval_substring /
        // eval_regex -- but a set that somehow held one is not ours to discard.
        case FeatureType::Substring:
        case FeatureType::Regex:
            return true;

        // Reachable exactly (`string: "..."`) *and* by scan (`substring:` / `regex:`),
        // so an exact-value test alone would be unsound.
        case FeatureType::String:
            return exact_.count(feature) != 0 || keep_string(feature);

        // Everything else -- api, number, offset, mnemonic, operand[n].*, import,
        // export, section, function-name, characteristic, property, class, namespace,
        // basic block -- is only ever reached through features.find(), by eval_feature's
        // default branch or by Range. If no rule names this exact value, nothing can ask.
        default:
            return exact_.count(feature) != 0;
    }
}

}  // namespace capa
