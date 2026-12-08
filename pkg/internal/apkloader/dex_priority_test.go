package apkloader

import "testing"

func TestDEXPriorityKeepsPaddingAndPackageBoundaries(t *testing.T) {
	classes := []*ClassDef{
		{ClassName: "Laabab/padding;"},
		{ClassName: "Lcom/example/application/Unrelated;"},
		{ClassName: "Lcom/example/app/Service;"},
		{ClassName: "La/Obfuscated;"},
		{ClassName: "Lcom/example/app/Main;"},
	}
	ordered := prioritizeDEXClasses(classes, "com.example.app")
	for i, want := range []int{2, 4, 0, 1, 3} {
		if ordered[i] != classes[want] {
			t.Fatalf("class %d: got %s, want %s", i, ordered[i].ClassName, classes[want].ClassName)
		}
	}
	if classes[0].ClassName != "Laabab/padding;" {
		t.Fatal("modified parser's declaration order")
	}
}
