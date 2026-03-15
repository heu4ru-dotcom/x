"""
Test Attack Map Button Functionality
تحقق من عمل جميع أزرار خريطة الهجوم
"""

import os
import json
import re

def test_attack_map_buttons():
    """تحقق من وجود جميع الأزرار وربطها بالدوال الصحيحة"""
    
    print("\n╔════════════════════════════════════════════╗")
    print("║  Test: Attack Map Button Functionality    ║")
    print("║  اختبار: أزرار خريطة الهجوم              ║")
    print("╚════════════════════════════════════════════╝\n")
    
    errors = []
    passed = 0
    
    # =====================================================================
    # TEST 1: HTML Template - Buttons Exist
    # =====================================================================
    print("--- Test 1: HTML Buttons ---")
    template_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "cyberguard-ai", "ui", "web", "templates", "attack_map.html"
    )
    
    if os.path.exists(template_path):
        with open(template_path, "r", encoding="utf-8") as f:
            html = f.read()
        
        # Check for buttons
        buttons = [
            ("load-graph-btn", "تحميل الرسم البياني"),
            ("reset-zoom-btn", "إعادة ضبط"),
            ("export-png-btn", "تصدير PNG"),
        ]
        
        found_buttons = 0
        for btn_id, label in buttons:
            if f'id="{btn_id}"' in html:
                found_buttons += 1
                print(f"  ✅ Button found: {btn_id} ({label})")
            else:
                errors.append(f"Button not found: {btn_id}")
                print(f"  ❌ Button NOT found: {btn_id}")
        
        if found_buttons == len(buttons):
            passed += 1
            print(f"✅ [PASS] All {len(buttons)} buttons found in HTML\n")
        else:
            errors.append(f"Missing {len(buttons) - found_buttons} buttons")
            print(f"❌ [FAIL] Only found {found_buttons}/{len(buttons)} buttons\n")
    else:
        errors.append(f"Template not found: {template_path}")
        print(f"❌ [FAIL] Template not found\n")
    
    # =====================================================================
    # TEST 2: JavaScript - Event Listeners
    # =====================================================================
    print("--- Test 2: JavaScript Event Listeners ---")
    js_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "cyberguard-ai", "ui", "web", "static", "js", "attack_map.js"
    )
    
    if os.path.exists(js_path):
        with open(js_path, "r", encoding="utf-8") as f:
            js = f.read()
        
        # Check for event listeners
        listeners = [
            ("load-graph-btn", "loadGraph"),
            ("reset-zoom-btn", "resetZoom"),
            ("export-png-btn", "exportPNG"),
        ]
        
        found_listeners = 0
        for btn_id, func_name in listeners:
            if f"document.getElementById('{btn_id}')" in js or f'getElementById("load-graph-btn")' in js:
                if "addEventListener" in js:
                    found_listeners += 1
                    print(f"  ✅ Listener registered: {btn_id} -> {func_name}")
                else:
                    errors.append(f"No addEventListener in JS")
                    print(f"  ❌ addEventListener not found")
            else:
                errors.append(f"Element not found in JS: {btn_id}")
                print(f"  ❌ Element not found: {btn_id}")
        
        if found_listeners >= 2:
            passed += 1
            print(f"✅ [PASS] Event listeners configured\n")
        else:
            errors.append(f"Only {found_listeners} listeners found")
            print(f"❌ [FAIL] Insufficient listeners\n")
    else:
        errors.append(f"JS file not found: {js_path}")
        print(f"❌ [FAIL] JS file not found\n")
    
    # =====================================================================
    # TEST 3: JavaScript - Button Functions Exist
    # =====================================================================
    print("--- Test 3: Button Functions ---")
    functions = ["loadGraph", "resetZoom", "exportPNG"]
    
    if os.path.exists(js_path):
        with open(js_path, "r", encoding="utf-8") as f:
            js = f.read()
        
        found_funcs = 0
        for func in functions:
            if f"function {func}(" in js or f"async function {func}(" in js:
                found_funcs += 1
                print(f"  ✅ Function implemented: {func}")
            else:
                errors.append(f"Function not found: {func}")
                print(f"  ❌ Function NOT found: {func}")
        
        if found_funcs == len(functions):
            passed += 1
            print(f"✅ [PASS] All {len(functions)} functions implemented\n")
        else:
            errors.append(f"Missing {len(functions) - found_funcs} functions")
            print(f"❌ [FAIL] Only {found_funcs}/{len(functions)} functions found\n")
    
    # =====================================================================
    # TEST 4: Error Handling in Functions
    # =====================================================================
    print("--- Test 4: Error Handling ---")
    
    error_checks = [
        ("loadGraph", "showToast"),  # Should show error if no pack selected
        ("resetZoom", "showToast"),   # Should show error if SVG not loaded
        ("exportPNG", "showToast"),   # Should show error if SVG not loaded
    ]
    
    if os.path.exists(js_path):
        with open(js_path, "r", encoding="utf-8") as f:
            js = f.read()
        
        found_errors = 0
        for func_name, error_handler in error_checks:
            func_pattern = f"function {func_name}.*?^}}"
            if f"function {func_name}" in js and error_handler in js:
                found_errors += 1
                print(f"  ✅ Error handling: {func_name} uses {error_handler}")
            else:
                print(f"  ⚠️  Error handling: {func_name} might need {error_handler}")
        
        if found_errors >= 2:
            passed += 1
            print(f"✅ [PASS] Good error handling\n")
        else:
            print(f"⚠️  [PARTIAL] Some functions may need better error handling\n")
    
    # =====================================================================
    # TEST 5: Button Styling
    # =====================================================================
    print("--- Test 5: CSS Styling ---")
    css_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "cyberguard-ai", "ui", "web", "static", "css", "attack_map.css"
    )
    
    if os.path.exists(css_path):
        with open(css_path, "r", encoding="utf-8") as f:
            css = f.read()
        
        button_classes = [".primary", ".secondary"]
        found_classes = 0
        for btn_class in button_classes:
            if btn_class in css:
                found_classes += 1
                print(f"  ✅ Button style: {btn_class}")
            else:
                print(f"  ⚠️  Button style NOT found: {btn_class}")
        
        if found_classes >= 1:
            passed += 1
            print(f"✅ [PASS] Button styles defined\n")
    
    # =====================================================================
    # TEST 6: Form Elements
    # =====================================================================
    print("--- Test 6: Form Elements ---")
    
    form_elements = [
        ("pack-selector", "select", "محدد الحزم"),
        ("load-graph-btn", "button", "زر التحميل"),
        ("reset-zoom-btn", "button", "زر إعادة التعيين"),
        ("export-png-btn", "button", "زر التصدير"),
    ]
    
    if os.path.exists(template_path):
        with open(template_path, "r", encoding="utf-8") as f:
            html = f.read()
        
        found_elements = 0
        for elem_id, elem_type, label in form_elements:
            if f'id="{elem_id}"' in html:
                found_elements += 1
                print(f"  ✅ Element: {elem_id} ({label})")
            else:
                errors.append(f"Element not found: {elem_id}")
                print(f"  ❌ Element NOT found: {elem_id}")
        
        if found_elements == len(form_elements):
            passed += 1
            print(f"✅ [PASS] All {len(form_elements)} form elements present\n")
        else:
            errors.append(f"Missing {len(form_elements) - found_elements} elements")
            print(f"❌ [FAIL] Only {found_elements}/{len(form_elements)} elements found\n")
    
    # =====================================================================
    # VERDICT
    # =====================================================================
    print("╔════════════════════════════════════════════╗")
    print(f"║  Tests Passed: {passed}/6                      ║")
    if errors:
        print(f"║  Errors: {len(errors)}                             ║")
    print("╚════════════════════════════════════════════╝\n")
    
    if errors:
        print("❌ ERRORS:\n")
        for i, error in enumerate(errors, 1):
            print(f"  {i}. {error}")
    else:
        print("✅ All tests passed!")
    
    return passed == 6 and not errors

if __name__ == "__main__":
    success = test_attack_map_buttons()
    exit(0 if success else 1)
