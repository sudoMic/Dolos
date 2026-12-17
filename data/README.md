# Bundled data

- `public_suffix_list.dat`: Public Suffix List snapshot (MPL-2.0, see the header of the file),
  2025-12-28 build, including the private section. Used offline to find the registrable
  domain (eTLD+1) of a host. Update it only with a deliberate commit.
- `../config/brands.yaml`: brand registry and neutral domains used by the lookalike checks.
