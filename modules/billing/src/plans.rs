use std::collections::{BTreeMap, BTreeSet, HashMap};

use kernel::AppError;
use serde::{Deserialize, Serialize};

const ACTIVE_STATUSES: [&str; 3] = ["active", "trialing", "past_due"];

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub prices: Vec<String>,
    #[serde(default)]
    pub features: BTreeSet<String>,
    #[serde(default)]
    pub limits: BTreeMap<String, i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    free: Plan,
    #[serde(default)]
    plans: BTreeMap<String, Plan>,
}

#[derive(Debug)]
pub struct Catalog {
    pub free: Plan,
    pub plans: BTreeMap<String, Plan>,
    by_price: HashMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Entitlements {
    pub plans: BTreeSet<String>,
    pub features: BTreeSet<String>,
    pub limits: BTreeMap<String, i64>,
}

impl Catalog {
    pub fn parse(text: &str) -> Result<Self, String> {
        let document: Document = toml::from_str(text).map_err(|error| error.to_string())?;
        if !document.free.prices.is_empty() {
            return Err("the free plan cannot have prices".into());
        }
        let mut by_price = HashMap::new();
        for (key, plan) in &document.plans {
            for price in &plan.prices {
                if !price.starts_with("pri_") {
                    return Err(format!("plan {key}: {price} is not a Paddle price id"));
                }
                if by_price.insert(price.clone(), key.clone()).is_some() {
                    return Err(format!("price {price} belongs to more than one plan"));
                }
            }
        }
        Ok(Self { free: document.free, plans: document.plans, by_price })
    }

    pub fn entitlements<'a>(
        &self,
        subscriptions: impl IntoIterator<Item = (&'a str, &'a [String])>,
    ) -> Entitlements {
        let mut entitlements = Entitlements {
            plans: BTreeSet::from(["free".to_owned()]),
            features: self.free.features.clone(),
            limits: self.free.limits.clone(),
        };
        let keys = subscriptions
            .into_iter()
            .filter(|(status, _)| ACTIVE_STATUSES.contains(status))
            .flat_map(|(_, prices)| prices.iter())
            .filter_map(|price| self.by_price.get(price));
        for key in keys {
            let Some(plan) = self.plans.get(key) else { continue };
            entitlements.plans.insert(key.clone());
            entitlements.features.extend(plan.features.iter().cloned());
            for (name, value) in &plan.limits {
                let limit = entitlements.limits.entry(name.clone()).or_insert(*value);
                *limit = (*limit).max(*value);
            }
        }
        if entitlements.plans.len() > 1 {
            entitlements.plans.remove("free");
        }
        entitlements
    }
}

impl Entitlements {
    pub fn require(&self, feature: &str) -> Result<(), AppError> {
        if self.features.contains(feature) {
            Ok(())
        } else {
            Err(AppError::UpgradeRequired(format!("feature {feature} is not included in the current plan")))
        }
    }

    #[must_use]
    pub fn limit(&self, name: &str) -> Option<i64> {
        self.limits.get(name).copied()
    }

    pub fn require_below(&self, name: &str, used: i64) -> Result<(), AppError> {
        match self.limit(name) {
            Some(limit) if used >= limit => Err(AppError::UpgradeRequired(format!(
                "limit {name} of {limit} reached for the current plan"
            ))),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLANS: &str = r#"
        [free]
        features = ["projects"]
        limits = { members = 3, projects = 1 }

        [plans.pro]
        name = "Pro"
        prices = ["pri_pro_month", "pri_pro_year"]
        features = ["exports"]
        limits = { members = 25, projects = 50 }

        [plans.storage]
        prices = ["pri_storage"]
        limits = { storage_gb = 100, members = 5 }
    "#;

    fn prices(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|id| (*id).to_owned()).collect()
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_catalogs_never_panic(text in ".{0,500}") {
            let _ = Catalog::parse(&text);
        }
    }

    #[test]
    fn free_plan_applies_without_subscriptions() {
        let catalog = Catalog::parse(PLANS).unwrap();
        let entitlements = catalog.entitlements([]);
        assert_eq!(entitlements.plans, BTreeSet::from(["free".to_owned()]));
        assert!(entitlements.require("projects").is_ok());
        assert!(matches!(entitlements.require("exports"), Err(AppError::UpgradeRequired(_))));
        assert!(entitlements.require_below("projects", 1).is_err());
        assert!(entitlements.require_below("projects", 0).is_ok());
        assert!(entitlements.require_below("unlimited", 1_000).is_ok());
    }

    #[test]
    fn active_subscriptions_combine_plans() {
        let catalog = Catalog::parse(PLANS).unwrap();
        let pro = prices(&["pri_pro_year", "pri_storage", "pri_unknown"]);
        let entitlements = catalog.entitlements([("active", pro.as_slice())]);
        assert_eq!(entitlements.plans, BTreeSet::from(["pro".to_owned(), "storage".to_owned()]));
        assert_eq!(entitlements.limit("members"), Some(25));
        assert_eq!(entitlements.limit("storage_gb"), Some(100));
        assert!(entitlements.features.contains("exports") && entitlements.features.contains("projects"));
    }

    #[test]
    fn inactive_subscriptions_grant_nothing() {
        let catalog = Catalog::parse(PLANS).unwrap();
        let pro = prices(&["pri_pro_month"]);
        for status in ["canceled", "paused"] {
            assert_eq!(
                catalog.entitlements([(status, pro.as_slice())]).plans,
                BTreeSet::from(["free".to_owned()])
            );
        }
        assert!(catalog.entitlements([("past_due", pro.as_slice())]).plans.contains("pro"));
    }

    #[test]
    fn rejects_invalid_catalogs() {
        assert!(Catalog::parse("[free]\nprices = [\"pri_x\"]").is_err());
        assert!(Catalog::parse("[free]\n[plans.a]\nprices = [\"x\"]").is_err());
        assert!(
            Catalog::parse("[free]\n[plans.a]\nprices = [\"pri_x\"]\n[plans.b]\nprices = [\"pri_x\"]")
                .is_err()
        );
        assert!(Catalog::parse("[free]\nfeatures = []\ntypo = 1").is_err());
    }
}
