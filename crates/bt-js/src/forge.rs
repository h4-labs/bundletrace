use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrayExpression, ArrayExpressionElement, Expression, NewExpression, ObjectExpression,
    ObjectPropertyKind, PropertyKey, UnaryOperator,
};
use oxc_ast_visit::{walk, Visit};
use oxc_parser::Parser;
use oxc_span::SourceType;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct ForgeConfigAudit {
    pub file: String,
    pub has_fuses_block: bool,
    pub fuses: BTreeMap<String, bool>,
}

struct ForgeVisitor {
    has_fuses_block: bool,
    fuses: BTreeMap<String, bool>,
}

impl ForgeVisitor {
    fn extract_fuse_object(&mut self, obj: &ObjectExpression<'_>) {
        for prop_kind in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(prop) = prop_kind else {
                continue;
            };
            let key_opt = match &prop.key {
                PropertyKey::StaticIdentifier(id) => Some(id.name.as_str()),
                PropertyKey::StringLiteral(s) => s.value.as_str(),
                _ => prop
                    .key
                    .as_expression()
                    .and_then(|e| match e.get_inner_expression() {
                        Expression::StaticMemberExpression(m) => Some(m.property.name.as_str()),
                        Expression::ComputedMemberExpression(m) => {
                            match m.expression.get_inner_expression() {
                                Expression::StringLiteral(s) => s.value.as_str(),
                                _ => None,
                            }
                        }
                        Expression::StringLiteral(s) => s.value.as_str(),
                        _ => None,
                    }),
            };
            let Some(key) = key_opt else {
                continue;
            };
            let val_opt = match prop.value.get_inner_expression() {
                Expression::BooleanLiteral(b) => Some(b.value),
                Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
                    match u.argument.get_inner_expression() {
                        Expression::BooleanLiteral(b) => Some(!b.value),
                        Expression::NumericLiteral(n) => Some(n.value == 0.0),
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some(v) = val_opt {
                self.fuses.insert(key.to_ascii_lowercase(), v);
            }
        }
    }
}

impl<'a> Visit<'a> for ForgeVisitor {
    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        let is_fuses_plugin = match it.callee.get_inner_expression() {
            Expression::Identifier(id) => id.name.as_str() == "FusesPlugin",
            Expression::StaticMemberExpression(m) => m.property.name.as_str() == "FusesPlugin",
            _ => false,
        };
        if is_fuses_plugin {
            self.has_fuses_block = true;
            if let Some(first_arg) = it.arguments.first() {
                if let Some(Expression::ObjectExpression(obj)) =
                    first_arg.as_expression().map(|e| e.get_inner_expression())
                {
                    self.extract_fuse_object(obj);
                }
            }
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_array_expression(&mut self, it: &ArrayExpression<'a>) {
        if it.elements.len() >= 2 {
            let is_plugin_name = matches!(
                &it.elements[0],
                ArrayExpressionElement::StringLiteral(s)
                    if s.value.as_str() == Some("@electron-forge/plugin-fuses")
            );
            if is_plugin_name {
                self.has_fuses_block = true;
                if let Some(Expression::ObjectExpression(obj)) = it.elements[1]
                    .as_expression()
                    .map(|e| e.get_inner_expression())
                {
                    self.extract_fuse_object(obj);
                }
            }
        }
        walk::walk_array_expression(self, it);
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        let mut is_plugin_obj = false;
        let mut config_obj: Option<&ObjectExpression<'a>> = None;
        for prop_kind in &it.properties {
            let ObjectPropertyKind::ObjectProperty(prop) = prop_kind else {
                continue;
            };
            let key = match &prop.key {
                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                PropertyKey::StringLiteral(s) => match s.value.as_str() {
                    Some(k) => k,
                    None => continue,
                },
                _ => continue,
            };
            if key == "name" {
                if let Expression::StringLiteral(s) = prop.value.get_inner_expression() {
                    if s.value.as_str() == Some("@electron-forge/plugin-fuses") {
                        is_plugin_obj = true;
                    }
                }
            } else if key == "config" {
                if let Expression::ObjectExpression(obj) = prop.value.get_inner_expression() {
                    config_obj = Some(obj);
                }
            }
        }
        if is_plugin_obj {
            self.has_fuses_block = true;
            if let Some(obj) = config_obj {
                self.extract_fuse_object(obj);
            }
        }
        walk::walk_object_expression(self, it);
    }
}

pub fn parse_electron_forge_config(source: &str, file_label: &str) -> ForgeConfigAudit {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(file_label)
        .unwrap_or_default()
        .with_module(true);
    let parsed = Parser::new(&allocator, source, source_type).parse();
    let mut visitor = ForgeVisitor {
        has_fuses_block: false,
        fuses: BTreeMap::new(),
    };
    visitor.visit_program(&parsed.program);
    ForgeConfigAudit {
        file: file_label.to_string(),
        has_fuses_block: visitor.has_fuses_block,
        fuses: visitor.fuses,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ts_forge_config_with_fuses_plugin() {
        let src = r#"
import { FusesPlugin } from '@electron-forge/plugin-fuses';
import { FuseV1Options, FuseVersion } from '@electron/fuses';

const config = {
  plugins: [
    new FusesPlugin({
      version: FuseVersion.V1,
      [FuseV1Options.RunAsNode]: true,
      [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: false,
      [FuseV1Options.OnlyLoadAppFromAsar]: true,
      [FuseV1Options.EnableCookieEncryption]: !1,
    }),
  ],
};
export default config;
"#;
        let audit = parse_electron_forge_config(src, "forge.config.ts");
        assert!(audit.has_fuses_block);
        assert_eq!(audit.fuses.get("runasnode"), Some(&true));
        assert_eq!(
            audit.fuses.get("enableembeddedasarintegrityvalidation"),
            Some(&false)
        );
        assert_eq!(audit.fuses.get("onlyloadappfromasar"), Some(&true));
        assert_eq!(audit.fuses.get("enablecookieencryption"), Some(&false));
    }

    #[test]
    fn parses_cjs_forge_config_tuple_and_object_plugins() {
        let tuple_src = r#"
module.exports = {
  plugins: [
    ['@electron-forge/plugin-fuses', { runAsNode: false, onlyLoadAppFromAsar: false }],
  ],
};
"#;
        let a1 = parse_electron_forge_config(tuple_src, "forge.config.js");
        assert!(a1.has_fuses_block);
        assert_eq!(a1.fuses.get("runasnode"), Some(&false));
        assert_eq!(a1.fuses.get("onlyloadappfromasar"), Some(&false));

        let obj_src = r#"
module.exports = {
  plugins: [
    {
      name: '@electron-forge/plugin-fuses',
      config: {
        enableNodeOptionsEnvironmentVariable: true,
        grantFileProtocolExtraPrivileges: false,
      },
    },
  ],
};
"#;
        let a2 = parse_electron_forge_config(obj_src, "forge.config.cjs");
        assert!(a2.has_fuses_block);
        assert_eq!(
            a2.fuses.get("enablenodeoptionsenvironmentvariable"),
            Some(&true)
        );
        assert_eq!(
            a2.fuses.get("grantfileprotocolextraprivileges"),
            Some(&false)
        );
    }

    #[test]
    fn flags_forge_config_without_fuses_plugin() {
        let src = r#"module.exports = { packagerConfig: { asar: true }, plugins: [] };"#;
        let audit = parse_electron_forge_config(src, "forge.config.js");
        assert!(!audit.has_fuses_block);
        assert!(audit.fuses.is_empty());
    }
}
