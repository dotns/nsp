use std::{collections::BTreeMap, net::IpAddr};

use nsp_core::config::NewvOlConfig;
use nsp_ss_driver::LegacyUserSpec;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;

use super::{
    report::Delta,
    sync::{password, rate_mbps},
};
use crate::newv::common::{self, LineStatus};

#[derive(Deserialize)]
pub(super) struct NodeInfo {
    code: u16,
    data: NodeData,
}

#[derive(Deserialize)]
struct NodeData {
    node_info: Node,
    user_info: Users,
}

#[derive(Deserialize)]
struct Node {
    group: String,
    linetype: String,
}

type User = (String, u16, i64);

#[derive(Deserialize)]
#[serde(untagged)]
enum Users {
    List(Vec<User>),
    Groups(BTreeMap<String, Vec<User>>),
}

impl NodeInfo {
    /// Users already expired at `now` are skipped, as the old node did.
    pub(super) fn specs(self, cfg: &NewvOlConfig, now: i64) -> anyhow::Result<Vec<LegacyUserSpec>> {
        anyhow::ensure!(self.code == 200, "node_info returned code {}", self.code);
        let secret = cfg
            .mgmt_secret
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing OL secret"))?;
        let node = self.data.node_info;
        let rate = rate_mbps(cfg, &node.group, &node.linetype) * 1000;
        let groups = match self.data.user_info {
            Users::List(users) => BTreeMap::from([(node.group, users)]),
            Users::Groups(groups) => groups,
        };
        Ok(groups
            .into_iter()
            .flat_map(|(group, users)| {
                users
                    .into_iter()
                    .filter(move |(_, _, expires)| *expires > now)
                    .map(move |(id, port, expires)| LegacyUserSpec {
                        user_id: format!("newvol-{id}"),
                        password: password(secret.expose_secret(), &id, &group, port).into(),
                        name: id,
                        port,
                        method: "chacha20-ietf-poly1305".into(),
                        rate_kbps: rate,
                        expires_at: Some(expires),
                    })
            })
            .collect())
    }
}

#[derive(Clone)]
pub(super) struct Api {
    pub client: reqwest::Client,
    base: String,
    key: SecretString,
    pub endpoint: String,
    host: String,
}

impl Api {
    pub fn new(base: String, key: SecretString, endpoint: String) -> anyhow::Result<Self> {
        let url = reqwest::Url::parse(&base)?;
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
            "invalid OL API URL"
        );
        let (host, _) = endpoint
            .rsplit_once(':')
            .ok_or_else(|| anyhow::anyhow!("invalid OL route_id"))?;
        Ok(Self {
            client: common::http_client()?,
            base: base.trim_end_matches('/').into(),
            key,
            host: host.trim_matches(['[', ']']).into(),
            endpoint,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/v3/api/ol/{path}", self.base)
    }

    pub async fn node_info(&self) -> anyhow::Result<NodeInfo> {
        Ok(self
            .client
            .get(self.url("node_info"))
            .header("APIKEY", self.key.expose_secret())
            .query(&[("host", &self.host)])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    pub async fn line(&self, status: &LineStatus) -> reqwest::Result<()> {
        common::send_line(&self.client, &self.url("line_info"), &self.key, status).await
    }

    pub async fn traffic(&self, data: &BTreeMap<String, Delta>) -> reqwest::Result<()> {
        self.post(
            "traffic_info",
            &serde_json::json!({"endpoint":self.endpoint,"count":data.len(),"data":data}),
        )
        .await
    }

    pub async fn online(&self, data: &[(String, IpAddr, u16)]) -> reqwest::Result<()> {
        self.post(
            "online_client_ip",
            &serde_json::json!({"node":self.host,"data":data}),
        )
        .await
    }

    async fn post(&self, path: &str, body: &serde_json::Value) -> reqwest::Result<()> {
        self.client
            .post(self.url(path))
            .header("APIKEY", self.key.expose_secret())
            .json(body)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}
