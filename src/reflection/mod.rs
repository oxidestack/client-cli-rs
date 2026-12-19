//! The two `ReflectionUtil`s: kcadm's works on untyped JSON ([`admin`]), kcreg's on typed representations through
//! Java reflection ([`registration`], where a static [`registration::Class`] description stands in for reflection;
//! the classes kcreg uses are in [`representations`]), and Jackson's typed binding of those classes ([`jackson`]).

pub mod admin;
pub mod jackson;
pub mod registration;
pub mod representations;
