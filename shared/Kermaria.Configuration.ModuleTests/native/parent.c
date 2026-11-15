/* Independent test fixture with a real transitive DLL dependency. */
__declspec(dllimport) int fixture_value(void);
__declspec(dllexport) int parent_value(void) { return fixture_value(); }
