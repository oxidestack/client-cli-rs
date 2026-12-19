//! `get-roles`, `add-roles`, `remove-roles` and `set-password`: upstream's `GetRolesCmd`, `AddRolesCmd`,
//! `RemoveRolesCmd`, `SetPasswordCmd` and the lookups of `org.keycloak.client.admin.cli.operations`
//! (`OperationUtils`, `LocalSearch`, `ClientOperations`, `GroupOperations`, `RoleOperations`, `UserOperations`).

use serde_json::{Map, Value};

use crate::cli::ParsedCommand;
use crate::config::ConfigHandler;
use crate::error::{CliError, Result};
use crate::http::{self, Headers, HeadersBody, compose_resource_url};

use super::session::{Target, establish};
use super::{CMD, Context};

/// `OperationUtils.DEFAULT_QUERY_PARAMS`.
const DEFAULT_QUERY_PARAMS: [&str; 4] = ["first", "0", "max", "2"];

/// `LocalSearch.exactMatchOne`: the one item whose `attr` (as text) equals `value`; more than one is an error.
fn exact_match_one<'a>(items: &'a [Value], value: &str, attr: &str) -> Result<Option<&'a Value>> {
    let matched: Vec<&Value> =
        items.iter().filter(|item| item.get(attr).is_some_and(|n| as_text(n) == value)).collect();
    match matched.len() {
        0 => Ok(None),
        1 => Ok(Some(matched[0])),
        _ => Err(CliError::runtime("More than one match")),
    }
}

/// `JsonNode.asText()`.
fn as_text(node: &Value) -> String {
    match node {
        Value::String(s) => s.clone(),
        Value::Null => "null".to_owned(),
        Value::Array(_) | Value::Object(_) => String::new(),
        other => crate::json::node_to_string(other),
    }
}

/// `doGetJSON(LIST_OF_NODES.class, …)`: a JSON array of objects.
fn get_list(url: &str, auth: Option<&str>) -> Result<Vec<Value>> {
    match http::do_get_json(url, auth)? {
        Value::Array(items) => Ok(items),
        _ => Err(CliError::runtime("Failed to read JSON response")),
    }
}

/// Java's `capitalize` (`HttpUtil`): the first letter upper-cased.
fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// `OperationUtils.getAttrForType`.
#[allow(clippy::too_many_arguments)]
fn get_attr_for_type(
    root_url: &str,
    realm: &str,
    auth: Option<&str>,
    resource_endpoint: &str,
    attr_name: &str,
    attr_value: &str,
    input_attr_name: &str,
    return_attr_name: &str,
    endpoint_params: Option<&[&str]>,
) -> Result<String> {
    let resource_url = compose_resource_url(root_url, realm, resource_endpoint);
    let resource_url = http::add_query_params_to_uri_pairs(&resource_url, &[attr_name, attr_value])?;
    let resource_url =
        http::add_query_params_to_uri_pairs(&resource_url, endpoint_params.unwrap_or(&DEFAULT_QUERY_PARAMS))?;
    let results = get_list(&resource_url, auth)?;
    let found = exact_match_one(&results, attr_value, input_attr_name).map_err(|e| {
        CliError::runtime(format!("Multiple {resource_endpoint} found for {input_attr_name}: {attr_value}"))
            .caused_by(e)
    })?;
    let type_name = http::singularize(resource_endpoint);
    let Some(found) = found else {
        if results.len() > 1 {
            return Err(CliError::runtime(format!(
                "Some matches, but not an exact match, found for {} with {input_attr_name}: {attr_value}. Try using a more unique search, such as an id.",
                capitalize(&type_name)
            )));
        }
        return Err(CliError::runtime(format!(
            "{} not found for {input_attr_name}: {attr_value}",
            capitalize(&type_name)
        )));
    };
    match found.get(return_attr_name) {
        Some(attr) => Ok(as_text(attr)),
        None => Err(CliError::runtime(format!("Returned {type_name} info has no '{return_attr_name}' attribute"))),
    }
}

/// `ClientOperations.getIdFromClientId`.
fn client_id_to_id(t: &Target, client_id: &str) -> Result<String> {
    get_attr_for_type(
        &t.admin_root,
        &t.realm,
        t.auth.as_deref(),
        "clients",
        "clientId",
        client_id,
        "clientId",
        "id",
        None,
    )
}

/// `UserOperations.getIdFromUsername`.
fn username_to_id(t: &Target, username: &str) -> Result<String> {
    let params: &[&str] = &["exact", "true"];
    get_attr_for_type(
        &t.admin_root,
        &t.realm,
        t.auth.as_deref(),
        "users",
        "username",
        username,
        "username",
        "id",
        Some(params),
    )
}

/// `GroupOperations.getIdFromName` / `getIdFromPath`.
fn group_to_id(t: &Target, name: Option<&str>, path: Option<&str>) -> Result<Option<String>> {
    let auth = t.auth.as_deref();
    if let Some(name) = name {
        let params: &[&str] = &["exact", "true"];
        return get_attr_for_type(&t.admin_root, &t.realm, auth, "groups", "search", name, "name", "id", Some(params))
            .map(Some);
    }
    if let Some(path) = path {
        return get_attr_for_type(&t.admin_root, &t.realm, auth, "groups", "path", path, "path", "id", None).map(Some);
    }
    Ok(None)
}

/// `RoleOperations.getIdFromRoleName`.
fn role_name_to_id(t: &Target, name: &str) -> Result<String> {
    get_attr_for_type(&t.admin_root, &t.realm, t.auth.as_deref(), "roles", "search", name, "name", "id", None)
}

/// `RoleOperations.getClientRoleNameFromId`.
fn client_role_name_from_id(t: &Target, cid: Option<&str>, rid: &str) -> Result<String> {
    let endpoint = format!("clients/{}/roles", cid.unwrap_or("null"));
    get_attr_for_type(&t.admin_root, &t.realm, t.auth.as_deref(), &endpoint, "id", rid, "id", "name", None)
}

/// The options shared by the role commands.
struct RoleTargets {
    uusername: Option<String>,
    uid: Option<String>,
    cclientid: Option<String>,
    cid: Option<String>,
    rname: Option<String>,
    rid: Option<String>,
    gname: Option<String>,
    gpath: Option<String>,
    gid: Option<String>,
}

impl RoleTargets {
    fn of(cmd: &ParsedCommand) -> Self {
        let s = |name: &str| cmd.str(name).map(str::to_owned);
        RoleTargets {
            uusername: s("--uusername"),
            uid: s("--uid"),
            cclientid: s("--cclientid"),
            cid: s("--cid"),
            rname: s("--rname"),
            rid: s("--rid"),
            gname: s("--gname"),
            gpath: s("--gpath"),
            gid: s("--gid"),
        }
    }

    fn user(&self) -> bool {
        self.uid.is_some() || self.uusername.is_some()
    }

    fn client(&self) -> bool {
        self.cid.is_some() || self.cclientid.is_some()
    }

    fn group(&self) -> bool {
        self.gid.is_some() || self.gname.is_some() || self.gpath.is_some()
    }

    fn composite(&self) -> bool {
        self.rid.is_some() || self.rname.is_some()
    }

    fn uid(&mut self, t: &Target) -> Result<String> {
        if self.uid.is_none() {
            self.uid = Some(username_to_id(t, self.uusername.as_deref().unwrap_or_default())?);
        }
        Ok(self.uid.clone().unwrap_or_default())
    }

    fn cid(&mut self, t: &Target) -> Result<String> {
        if self.cid.is_none() {
            self.cid = Some(client_id_to_id(t, self.cclientid.as_deref().unwrap_or_default())?);
        }
        Ok(self.cid.clone().unwrap_or_default())
    }

    fn gid(&mut self, t: &Target) -> Result<String> {
        if let Some(gid) = group_to_id(t, self.gname.as_deref(), self.gpath.as_deref())? {
            self.gid = Some(gid);
        }
        Ok(self.gid.clone().unwrap_or_else(|| "null".to_owned()))
    }

    /// The checks `GetRolesCmd.processOptions` and `AddRolesCmd.process` share, in their order.
    fn check_user_and_group(&self) -> Result<()> {
        if self.uid.is_some() && self.uusername.is_some() {
            return Err(iae("Incompatible options: --uid and --uusername are mutually exclusive"));
        }
        let g = [&self.gid, &self.gname, &self.gpath].iter().filter(|o| o.is_some()).count();
        if g > 1 {
            return Err(iae("Incompatible options: --gid, --gname and --gpath are mutually exclusive"));
        }
        Ok(())
    }

    fn check_combinations(&self) -> Result<()> {
        if self.user() && self.group() {
            return Err(iae(
                "Incompatible options: --uusername / --uid can't be used at the same time as --gname / --gid / --gpath",
            ));
        }
        if self.user() && self.composite() {
            return Err(iae(
                "Incompatible options: --uusername / --uid can't be used at the same time as --rname / --rid",
            ));
        }
        if self.group() && self.composite() {
            return Err(iae(
                "Incompatible options: --rname / --rid can't be used at the same time as --gname / --gid / --gpath",
            ));
        }
        Ok(())
    }
}

fn iae(message: &str) -> CliError {
    CliError::illegal_argument(message)
}

/// `GetRolesCmd.processOptions` (before `AbstractRequestCmd`'s): the option checks.
pub fn get_roles_check(cmd: &ParsedCommand) -> Result<()> {
    let r = RoleTargets::of(cmd);
    r.check_user_and_group()?;
    if cmd.str("--roleid").is_some() && cmd.str("--rolename").is_some() {
        return Err(iae("Incompatible options: --roleid and --rolename are mutually exclusive"));
    }
    if r.rid.is_some() && r.rname.is_some() {
        return Err(iae("Incompatible options: --rid and --rname are mutually exclusive"));
    }
    if r.cid.is_some() && r.cclientid.is_some() {
        return Err(iae("Incompatible options: --cid and --cclientid are mutually exclusive"));
    }
    r.check_combinations()?;
    let (all, effective, available) = (cmd.flag("--all"), cmd.flag("--effective"), cmd.flag("--available"));
    if all && effective {
        return Err(iae("Incompatible options: --all can't be used at the same time as --effective"));
    }
    if all && available {
        return Err(iae("Incompatible options: --all can't be used at the same time as --available"));
    }
    Ok(())
}

/// `GetRolesCmd.process` up to `super.process()`: the resource URL to get.
pub fn get_roles_uri(cmd: &ParsedCommand, ctx: &mut Context<'_>, handler: &mut dyn ConfigHandler) -> Result<String> {
    let t = establish(cmd, ctx, handler)?;
    let mut r = RoleTargets::of(cmd);
    let (all, effective, available) = (cmd.flag("--all"), cmd.flag("--effective"), cmd.flag("--available"));
    let mut rolename = cmd.str("--rolename").map(str::to_owned);
    let roleid = cmd.str("--roleid").map(str::to_owned);
    let compose = |uri: String| compose_resource_url(&t.admin_root, &t.realm, &uri);
    let mappings = |base: String, r: &mut RoleTargets| -> Result<String> {
        Ok(if r.client() {
            let cid = r.cid(&t)?;
            if available {
                format!("{base}/role-mappings/clients/{cid}/available")
            } else if effective {
                format!("{base}/role-mappings/clients/{cid}/composite")
            } else {
                format!("{base}/role-mappings/clients/{cid}")
            }
        } else if available {
            format!("{base}/role-mappings/realm/available")
        } else if effective {
            format!("{base}/role-mappings/realm/composite")
        } else {
            format!("{base}{}", if all { "/role-mappings" } else { "/role-mappings/realm" })
        })
    };
    if r.user() {
        let uid = r.uid(&t)?;
        return Ok(compose(mappings(format!("users/{uid}"), &mut r)?));
    }
    if r.group() {
        let gid = r.gid(&t)?;
        return Ok(compose(mappings(format!("groups/{gid}"), &mut r)?));
    }
    if r.composite() {
        let mut uri = match &r.rname {
            Some(rname) => format!("roles/{rname}"),
            None => format!("roles-by-id/{}", r.rid.as_deref().unwrap_or_default()),
        };
        if r.client() {
            let cid = r.cid(&t)?;
            if available {
                return Err(iae(&format!(
                    "Option --available not supported with composite roles. Try '{CMD} get-roles --cid {cid}' for full list of client roles for that client"
                )));
            }
            if effective {
                return Err(iae("Option --effective not supported with composite roles."));
            }
            uri.push_str(&format!("/composites/clients/{cid}"));
        } else {
            if available {
                return Err(iae(&format!(
                    "Option --available not supported with composite roles. Try '{CMD} get-roles' for full list of realm roles"
                )));
            }
            if effective {
                return Err(iae("Option --effective not supported with composite roles."));
            }
            uri.push_str(if all { "/composites" } else { "/composites/realm" });
        }
        return Ok(compose(uri));
    }
    let role_specified = rolename.is_some() || roleid.is_some();
    if r.client() {
        let cid = r.cid(&t)?;
        if role_specified {
            if rolename.is_none() {
                rolename = Some(client_role_name_from_id(&t, Some(&cid), roleid.as_deref().unwrap_or_default())?);
            }
            return Ok(compose(format!("clients/{cid}/roles/{}", rolename.unwrap_or_default())));
        }
        return Ok(compose(format!("clients/{cid}/roles")));
    }
    if role_specified {
        if rolename.is_none() {
            // Upstream looks the id up among the roles of client `null` here.
            rolename = Some(client_role_name_from_id(&t, None, roleid.as_deref().unwrap_or_default())?);
        }
        return Ok(compose(format!("roles/{}", rolename.unwrap_or_default())));
    }
    Ok(compose("roles".to_owned()))
}

/// `AddRolesCmd.process` (`add`) and `RemoveRolesCmd.process`.
pub fn change_roles(
    add: bool,
    cmd: &ParsedCommand,
    ctx: &mut Context<'_>,
    handler: &mut dyn ConfigHandler,
) -> Result<()> {
    let mut r = RoleTargets::of(cmd);
    let names = cmd.list("--rolename").to_vec();
    let ids = cmd.list("--roleid").to_vec();
    r.check_user_and_group()?;
    if names.is_empty() && ids.is_empty() {
        let verb = if add { "add" } else { "remove" };
        return Err(iae(&format!(
            "No role to {verb} specified. Use --rolename or --roleid to specify roles to {verb}"
        )));
    }
    if r.cid.is_some() && r.cclientid.is_some() {
        return Err(iae("Incompatible options: --cid and --cclientid are mutually exclusive"));
    }
    if r.rid.is_some() && r.rname.is_some() {
        return Err(iae("Incompatible options: --rid and --rname are mutually exclusive"));
    }
    r.check_combinations()?;
    if !r.user() && !r.group() && !r.composite() {
        return Err(iae(
            "No user nor group nor composite role specified. Use --uusername / --uid to specify user or --gname / --gid / --gpath to specify group or --rname / --rid to specify a composite role",
        ));
    }

    let t = establish(cmd, ctx, handler)?;
    let auth = t.auth.as_deref();
    let base = if r.user() {
        format!("users/{}/role-mappings", r.uid(&t)?)
    } else if r.group() {
        format!("groups/{}/role-mappings", r.gid(&t)?)
    } else {
        if r.rid.is_none() {
            r.rid = Some(role_name_to_id(&t, r.rname.as_deref().unwrap_or_default())?);
        }
        format!("roles-by-id/{}/composites", r.rid.as_deref().unwrap_or_default())
    };
    let composite = !r.user() && !r.group();
    let (available, endpoint) = if r.client() {
        let cid = r.cid(&t)?;
        let roles = get_list(&compose_resource_url(&t.admin_root, &t.realm, &format!("clients/{cid}/roles")), auth)?;
        (roles, if composite { base } else { format!("{base}/clients/{cid}") })
    } else {
        let roles = get_list(&compose_resource_url(&t.admin_root, &t.realm, "roles"), auth)?;
        (roles, if composite { base } else { format!("{base}/realm") })
    };
    let roles = role_representations(&names, &ids, &available)?;
    let url = compose_resource_url(&t.admin_root, &t.realm, &endpoint);
    http::do_send_json(if add { "post" } else { "delete" }, &url, auth, &Value::Array(roles))
}

/// `getRoleRepresentations`: the roles named, then the roles by id, each once (upstream collects them in a
/// `HashSet`, whose order is not part of the contract; here the first occurrence keeps its place).
fn role_representations(names: &[String], ids: &[String], roles: &[Value]) -> Result<Vec<Value>> {
    let mut out: Vec<Value> = Vec::new();
    for (values, attr) in [(names, "name"), (ids, "id")] {
        for value in values {
            let found = exact_match_one(roles, value, attr)?;
            let Some(found) = found else {
                return Err(CliError::runtime(format!("Role not found for {attr}: {value}")));
            };
            if !out.contains(found) {
                out.push(found.clone());
            }
        }
    }
    Ok(out)
}

/// `SetPasswordCmd.process`.
pub fn set_password(cmd: &ParsedCommand, ctx: &mut Context<'_>, handler: &mut dyn ConfigHandler) -> Result<()> {
    let username = cmd.str("--username");
    let mut userid = cmd.str("--userid").map(str::to_owned);
    if userid.is_none() && username.is_none() {
        return Err(iae("No user specified. Use --username or --userid to specify user"));
    }
    if userid.is_some() && username.is_some() {
        return Err(iae("Options --userid and --username are mutually exclusive"));
    }
    let pass = match cmd.str("--new-password") {
        Some(pass) => pass.to_owned(),
        None => (ctx.prompt)("password")?,
    };
    let t = establish(cmd, ctx, handler)?;
    if let Some(username) = username {
        userid = Some(username_to_id(&t, username)?);
    }
    // UserOperations.resetUserPassword
    let url =
        compose_resource_url(&t.admin_root, &t.realm, &format!("users/{}/reset-password", userid.unwrap_or_default()));
    let mut headers = Headers::new();
    if let Some(auth) = &t.auth {
        headers.add("Authorization", auth);
    }
    headers.add("Content-Type", "application/json");
    // `CredentialRepresentation` as `JsonSerialization` writes it: its non-null fields in declaration order.
    let mut credential = Map::new();
    credential.insert("type".to_owned(), Value::String("password".to_owned()));
    credential.insert("value".to_owned(), Value::String(pass));
    credential.insert("temporary".to_owned(), Value::Bool(cmd.flag("--temporary")));
    let body = crate::json::to_compact_string(&Value::Object(credential));
    let response = http::do_request("put", &url, &HeadersBody::with_body(headers, body.clone()))
        .map_err(|e| CliError::runtime(format!("HTTP request failed: PUT {url}\n{body}")).caused_by(e))?;
    response.check_success()
}
